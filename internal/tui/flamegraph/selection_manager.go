package flamegraph

import (
	"cmp"
	"slices"
	"strings"
	"time"

	common "git.buetow.org/ior/internal/tui/common"
)

// wishClock is the clock the wanted-path expiry reads; tests replace it.
var wishClock = time.Now

// SelectionManager tracks the currently selected frame index and its subtree
// highlight set. It does not own the frame slice or the search state: the
// frames and ancestry index come from the FrameAnimator and the navigability
// rule comes from the SearchController, so every method receives them as
// arguments and the manager never reaches into another collaborator.
type SelectionManager struct {
	selectedIdx int
	subtreeSet  map[int]bool
	// wantedPath is the path the user selected but restoreByPath could only
	// approximate (typically because a baseline reset emptied the trie and
	// only the root frame is left). It is a wish: every restore looks for
	// wantedPath again, so the selection returns once the frame does. The
	// wish ends when the frame is found, when the user moves the selection
	// (cancelWish, called by every user-driven mutator - never inferred from
	// where the selection happens to sit), on reset(), or after
	// common.SelectionWishGrace since it was first made.
	wantedPath string
	// wantedSince is when wantedPath was first made, the start of the grace
	// window. It is not moved by repeating the same wish.
	wantedSince time.Time
}

// frameFilter reports whether frame idx may be selected. A nil frameFilter
// admits every frame, which is the "no search filter active" case.
type frameFilter func(idx int) bool

// admits reports whether idx passes the filter; nil admits everything.
func (f frameFilter) admits(idx int) bool {
	return f == nil || f(idx)
}

// newSelectionManager constructs a SelectionManager with default state.
func newSelectionManager() SelectionManager {
	return SelectionManager{
		subtreeSet: make(map[int]bool),
	}
}

// selected returns the selected frame index. It may be out of range for the
// current frames; callers that index with it must bounds-check or clamp first.
func (s *SelectionManager) selected() int {
	return s.selectedIdx
}

// subtree returns the highlight set for the current selection: the selected
// frame, its descendants and its ancestors. The map is owned by the manager and
// is refilled in place, so callers must not retain or mutate it.
func (s *SelectionManager) subtree() map[int]bool {
	return s.subtreeSet
}

// selectedPath returns the path of the selected frame, or "" when the
// selection does not address a frame in frames.
func (s *SelectionManager) selectedPath(frames []tuiFrame) string {
	if s.selectedIdx < 0 || s.selectedIdx >= len(frames) {
		return ""
	}
	return frames[s.selectedIdx].Path
}

// selectFrame moves the selection to idx and refreshes the subtree highlight.
// An idx outside frames is rejected and leaves the selection unchanged.
func (s *SelectionManager) selectFrame(frames []tuiFrame, ancestry frameAncestry, idx int) bool {
	if idx < 0 || idx >= len(frames) {
		return false
	}
	s.cancelWish()
	s.selectedIdx = idx
	s.refreshSubtree(frames, ancestry)
	return true
}

// refreshSubtree recomputes the subtree highlight for the current selection.
func (s *SelectionManager) refreshSubtree(frames []tuiFrame, ancestry frameAncestry) {
	s.subtreeSet = subtreeSetUsingAncestry(frames, s.selectedIdx, ancestry, s.subtreeSet)
}

// jumpToMatch moves the selection to the next (direction > 0) or previous
// (direction < 0) search match, wrapping around, and keeps the subtree
// highlight in sync. With no matches the selection does not move.
func (s *SelectionManager) jumpToMatch(frames []tuiFrame, ancestry frameAncestry, matchIndices map[int]bool, direction int) {
	s.cancelWish()
	s.selectedIdx, s.subtreeSet = jumpMatch(frames, matchIndices, ancestry, s.selectedIdx, direction, s.subtreeSet)
}

// reset returns the selection to the first frame and clears the highlight in
// place, as done when the snapshot state is discarded.
func (s *SelectionManager) reset() {
	s.selectedIdx = 0
	s.cancelWish()
	s.subtreeSet = resetBoolSet(s.subtreeSet)
}

// clamp ensures selectedIdx is within [0, len(frames)-1].
func (s *SelectionManager) clamp(frames []tuiFrame) {
	if len(frames) == 0 {
		s.selectedIdx = 0
		return
	}
	if s.selectedIdx < 0 {
		s.selectedIdx = 0
	}
	if s.selectedIdx >= len(frames) {
		s.selectedIdx = len(frames) - 1
	}
}

// filterActive reports whether a search filter is currently applied.
func filterActive(searchQuery string) bool {
	return strings.TrimSpace(searchQuery) != ""
}

// frameNavigable reports whether frame idx exists in frames and passes the
// navigability filter.
func frameNavigable(idx int, frames []tuiFrame, navigable frameFilter) bool {
	if idx < 0 || idx >= len(frames) {
		return false
	}
	return navigable.admits(idx)
}

// ensureNavigable moves selectedIdx to the first navigable frame when the
// current selection is hidden by a filter.
func (s *SelectionManager) ensureNavigable(frames []tuiFrame, matchIndices map[int]bool, navigable frameFilter) {
	if len(frames) == 0 {
		s.selectedIdx = 0
		return
	}
	s.clamp(frames)
	if frameNavigable(s.selectedIdx, frames, navigable) {
		return
	}
	// Prefer any existing match index.
	for _, idx := range orderedMatchIndices(matchIndices) {
		if frameNavigable(idx, frames, navigable) {
			s.selectedIdx = idx
			return
		}
	}
	// Fall back to the first navigable frame.
	for idx := range frames {
		if frameNavigable(idx, frames, navigable) {
			s.selectedIdx = idx
			return
		}
	}
}

// ensureVisible scrolls selectedIdx to a frame that is actually rendered when
// the layout is taller than the viewport. Visibility is determined by the row
// offset computed from the full frame set.
func (s *SelectionManager) ensureVisible(frames []tuiFrame, height int, navigable frameFilter) {
	if len(frames) == 0 {
		return
	}
	s.clamp(frames)
	s.ensureNavigable(frames, nil, navigable)
	if !frameNavigable(s.selectedIdx, frames, navigable) {
		return
	}
	rowOffset := visibleRowOffset(frames, height, navigable)
	selected := frames[s.selectedIdx]
	if selected.Row >= rowOffset {
		return
	}
	bestIdx := -1
	bestScore := int(^uint(0) >> 1)
	for idx, frame := range frames {
		if !frameNavigable(idx, frames, navigable) {
			continue
		}
		if frame.Row < rowOffset {
			continue
		}
		score := abs(frame.Row-rowOffset)*1000 + abs(frame.Col-selected.Col)
		if score < bestScore {
			bestIdx = idx
			bestScore = score
		}
	}
	if bestIdx >= 0 {
		s.selectedIdx = bestIdx
	}
}

// restoreByPath tries to set selectedIdx to the frame with the given path,
// the path the selection had before the frames were replaced. If the exact
// path is gone it falls back to a boundary-prefix match (an ancestor or
// descendant), but remembers the path as wanted: the frames vanish for a
// moment on every baseline reset (the auto-reset), and without that memory the
// fallback - the root frame - would itself become the remembered path and the
// selection would never come back when the data refills. See resolveWanted
// for which path is looked for.
func (s *SelectionManager) restoreByPath(frames []tuiFrame, path string) {
	path = s.resolveWanted(path)
	if path == "" {
		return
	}
	if len(frames) == 0 {
		// Nothing to select yet: keep looking for the path once frames exist.
		s.wish(path)
		return
	}
	for idx, frame := range frames {
		if frame.Path == path {
			s.selectedIdx = idx
			s.cancelWish()
			return
		}
	}
	if idx := closestRelative(frames, path); idx >= 0 {
		s.selectedIdx = idx
		s.wish(path)
	}
}

// closestRelative returns the frame that stands in for a vanished path: its
// nearest surviving ancestor (the longest frame path that is a boundary
// prefix of path), or, when no ancestor is left, the first descendant; -1
// without either. Taking the first relative in slice order always picked the
// root, since frames are depth-first and the root is an ancestor of
// everything - a pruned leaf threw the selection to the bottom of the graph
// instead of onto its parent.
func closestRelative(frames []tuiFrame, path string) int {
	ancestor, descendant := -1, -1
	for idx, frame := range frames {
		switch {
		case hasPathBoundaryPrefix(path, frame.Path):
			if ancestor < 0 || len(frame.Path) > len(frames[ancestor].Path) {
				ancestor = idx
			}
		case descendant < 0 && hasPathBoundaryPrefix(frame.Path, path):
			descendant = idx
		}
	}
	if ancestor >= 0 {
		return ancestor
	}
	return descendant
}

// resolveWanted picks the path restoreByPath should look for: the pending
// wantedPath while its grace lasts (prevPath is then only where the last
// approximation put the selection), otherwise prevPath itself. Whether the
// user moved since is not guessed from prevPath - a user who walks away from
// the fallback frame and back onto it would be indistinguishable from one who
// never moved - but recorded: every user-driven move calls cancelWish.
func (s *SelectionManager) resolveWanted(prevPath string) string {
	if s.wantedPath == "" {
		return prevPath
	}
	if wishClock().Sub(s.wantedSince) > common.SelectionWishGrace {
		s.cancelWish()
		return prevPath
	}
	return s.wantedPath
}

// wish remembers path as the frame to look for. Repeating the pending wish
// keeps the original start of the grace window, so a layout that never
// brings the frame back lets the wish expire.
func (s *SelectionManager) wish(path string) {
	if s.wantedPath == path {
		return
	}
	s.wantedPath, s.wantedSince = path, wishClock()
}

// cancelWish ends the wish: the frame was found, or the user (or a
// deliberate reset) took the selection somewhere on purpose.
func (s *SelectionManager) cancelWish() {
	s.wantedPath, s.wantedSince = "", time.Time{}
}

// moveVertical moves the selection one depth level up or down within the frame set.
// Picks the horizontally closest frame at the target depth.
func (s *SelectionManager) moveVertical(frames []tuiFrame, delta int, navigable frameFilter) {
	s.cancelWish()
	if len(frames) == 0 {
		return
	}
	s.clamp(frames)
	s.ensureNavigable(frames, nil, navigable)
	current := frames[s.selectedIdx]
	targets := framesAtDepthFiltered(frames, current.Depth+delta, navigable)
	if len(targets) == 0 {
		return
	}
	best := targets[0]
	bestDist := abs(frames[best].Col - current.Col)
	for _, idx := range targets[1:] {
		dist := abs(frames[idx].Col - current.Col)
		if dist < bestDist {
			best = idx
			bestDist = dist
		}
	}
	s.selectedIdx = best
}

// moveVerticalWithFallback tries primaryDelta, then fallbackDelta, then
// traversal order when the selection does not change.
func (s *SelectionManager) moveVerticalWithFallback(frames []tuiFrame, navigable frameFilter, primaryDelta, fallbackDelta, traversalDelta int) {
	s.cancelWish()
	before := s.selectedIdx
	s.moveVertical(frames, primaryDelta, navigable)
	if s.selectedIdx == before && fallbackDelta != 0 {
		s.moveVertical(frames, fallbackDelta, navigable)
	}
	if s.selectedIdx == before && traversalDelta != 0 {
		s.moveTraversal(frames, traversalDelta, navigable)
	}
}

// moveSibling navigates to the previous or next sibling at the same depth.
// Falls back to traversal order when there is only one sibling.
func (s *SelectionManager) moveSibling(frames []tuiFrame, delta int, navigable frameFilter) {
	s.cancelWish()
	if len(frames) == 0 {
		return
	}
	before := s.selectedIdx
	s.clamp(frames)
	s.ensureNavigable(frames, nil, navigable)
	current := frames[s.selectedIdx]
	siblings := framesAtDepthFiltered(frames, current.Depth, navigable)
	if len(siblings) <= 1 {
		s.moveTraversal(frames, delta, navigable)
		return
	}
	pos := indexOf(siblings, s.selectedIdx)
	if pos < 0 {
		s.moveTraversal(frames, delta, navigable)
		return
	}
	next := pos + delta
	if next < 0 {
		next = 0
	}
	if next >= len(siblings) {
		next = len(siblings) - 1
	}
	s.selectedIdx = siblings[next]
	if s.selectedIdx == before {
		s.moveTraversal(frames, delta, navigable)
	}
}

// jumpToTop moves the selection to the deepest frame closest to the current
// horizontal column.
func (s *SelectionManager) jumpToTop(frames []tuiFrame, navigable frameFilter) {
	s.cancelWish()
	if len(frames) == 0 {
		return
	}
	s.clamp(frames)
	s.ensureNavigable(frames, nil, navigable)
	currentCol := frames[s.selectedIdx].Col
	bestIdx := -1
	bestDepth := -1
	bestDist := int(^uint(0) >> 1)
	for idx, frame := range frames {
		if !navigable.admits(idx) {
			continue
		}
		dist := abs(frame.Col - currentCol)
		if frame.Depth > bestDepth {
			bestDepth = frame.Depth
			bestIdx = idx
			bestDist = dist
			continue
		}
		if frame.Depth == bestDepth {
			if dist < bestDist || (dist == bestDist && frame.Col < frames[bestIdx].Col) {
				bestIdx = idx
				bestDist = dist
			}
		}
	}
	if bestIdx >= 0 {
		s.selectedIdx = bestIdx
	}
}

// jumpToRoot moves the selection to the shallowest frame closest to the current
// horizontal column. Prefers the zoom root path when available.
func (s *SelectionManager) jumpToRoot(frames []tuiFrame, rootPath string, navigable frameFilter) {
	s.cancelWish()
	if len(frames) == 0 {
		return
	}
	s.clamp(frames)
	s.ensureNavigable(frames, nil, navigable)
	if rootPath != "" {
		for idx, frame := range frames {
			if frame.Path == rootPath && (s.selectedIdx == idx || navigable.admits(idx)) {
				s.selectedIdx = idx
				return
			}
		}
	}

	currentCol := frames[s.selectedIdx].Col
	bestIdx := -1
	bestDepth := int(^uint(0) >> 1)
	bestDist := int(^uint(0) >> 1)
	for idx, frame := range frames {
		if !navigable.admits(idx) {
			continue
		}
		dist := abs(frame.Col - currentCol)
		if frame.Depth < bestDepth {
			bestDepth = frame.Depth
			bestDist = dist
			bestIdx = idx
			continue
		}
		if frame.Depth == bestDepth {
			if dist < bestDist || (dist == bestDist && frame.Col < frames[bestIdx].Col) {
				bestDist = dist
				bestIdx = idx
			}
		}
	}
	if bestIdx >= 0 {
		s.selectedIdx = bestIdx
	}
}

// moveTraversal navigates through frames in depth-then-column order.
func (s *SelectionManager) moveTraversal(frames []tuiFrame, delta int, navigable frameFilter) {
	s.cancelWish()
	if len(frames) == 0 || delta == 0 {
		return
	}
	order := visibleTraversalOrder(frames, navigable)
	if len(order) == 0 {
		return
	}
	pos := indexOf(order, s.selectedIdx)
	if pos < 0 {
		pos = 0
	}
	next := pos + delta
	if next < 0 {
		next = 0
	}
	if next >= len(order) {
		next = len(order) - 1
	}
	s.selectedIdx = order[next]
}

// visibleTraversalOrder returns frame indices sorted by depth then column.
func visibleTraversalOrder(frames []tuiFrame, navigable frameFilter) []int {
	indices := make([]int, 0, len(frames))
	for idx := range frames {
		if !navigable.admits(idx) {
			continue
		}
		indices = append(indices, idx)
	}
	slices.SortFunc(indices, func(a, b int) int {
		left := frames[a]
		right := frames[b]
		if left.Depth != right.Depth {
			return cmp.Compare(left.Depth, right.Depth)
		}
		if left.Col != right.Col {
			return cmp.Compare(left.Col, right.Col)
		}
		if left.Row != right.Row {
			return cmp.Compare(left.Row, right.Row)
		}
		return cmp.Compare(a, b)
	})
	return indices
}

// visibleRowOffset computes the first logical row that fits within the visible
// area, accounting for toolbar and status lines.
func visibleRowOffset(frames []tuiFrame, height int, navigable frameFilter) int {
	if len(frames) == 0 {
		return 0
	}
	availableRows := height - 2 // toolbar + status
	if availableRows <= 0 {
		return 0
	}
	maxRow := maxFrameRowForSet(frames, navigable)
	if maxRow+1 <= availableRows {
		return 0
	}
	return maxRow + 1 - availableRows
}

// framesAtDepthFiltered returns the indices of the frames at depth that pass
// navigable, sorted by column.
func framesAtDepthFiltered(frames []tuiFrame, depth int, navigable frameFilter) []int {
	if depth < 0 {
		return nil
	}
	indices := make([]int, 0)
	for idx, frame := range frames {
		if !navigable.admits(idx) {
			continue
		}
		if frame.Depth == depth {
			indices = append(indices, idx)
		}
	}
	slices.SortFunc(indices, func(a, b int) int {
		return cmp.Compare(frames[a].Col, frames[b].Col)
	})
	return indices
}

// indexOf returns the position of target in values, or -1 if not found.
func indexOf(values []int, target int) int {
	for idx, value := range values {
		if value == target {
			return idx
		}
	}
	return -1
}
