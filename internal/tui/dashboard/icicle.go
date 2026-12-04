package dashboard

import (
	"cmp"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"

	"git.buetow.org/ior/internal/statsengine"
	common "git.buetow.org/ior/internal/tui/common"
)

type icicleNode struct {
	name     string
	fullPath string
	// remainder marks the leaf standing for the directories outside the
	// engine's top-N: it has no path, so fullPath holds remainderDirKey (its
	// selection identity) and name its label.
	remainder bool
	accesses  uint64
	bytes     uint64
	duration  uint64
	children  map[string]*icicleNode
}

type icicleTile struct {
	node      *icicleNode
	depth     int
	x         int
	w         int
	colorSlot int
}

// renderFilesIcicle renders the icicle chart for directory-based file stats.
func renderFilesIcicle(snap *statsengine.Snapshot, width, height int, metric bubbleMetric, selected int, isDark bool) string {
	if snap == nil {
		return fitTableLine("Files icicle: waiting for stats...", width)
	}
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 18
	}
	header := fmt.Sprintf("Files icicle | metric:%s | v mode | b metric | j/k select", treemapMetricLabel(metric))

	tiles, ok := buildIcicleTiles(snap, width, height, metric)
	if !ok {
		return fitPlaceholderLines(width, header, "Files icicle: no directory data", "sel: none")
	}
	if len(tiles) == 0 {
		return fitPlaceholderLines(width, header, "Files icicle: no visible tiles", "sel: none")
	}
	return renderIcicleGrid(header, tiles, width, height, metric, selected, isDark)
}

// buildIcicleTiles constructs the icicle tile layout from the snapshot's file data.
// Returns (nil, false) when there is no data to display.
func buildIcicleTiles(snap *statsengine.Snapshot, width, height int, metric bubbleMetric) ([]icicleTile, bool) {
	dirs := snapshotDirRows(snap)
	if len(dirs) == 0 {
		return nil, false
	}
	root := buildIcicleTree(dirs)
	children := sortedIcicleChildren(root, metric)
	if len(children) == 0 {
		return nil, false
	}
	chartHeight := height - 2
	if chartHeight < 4 {
		chartHeight = 4
	}
	tiles := make([]icicleTile, 0, 64)
	layoutIcicle(children, 0, width, 0, chartHeight, 0, metric, &tiles)
	return tiles, true
}

// renderIcicleGrid fills a 2-D grid with icicle tiles and assembles the final string.
func renderIcicleGrid(header string, tiles []icicleTile, width, height int, metric bubbleMetric, selected int, isDark bool) string {
	chartHeight := height - 2
	if chartHeight < 4 {
		chartHeight = 4
	}
	selected = clampOffset(selected, len(tiles))
	grid := newGridRows(width, chartHeight)
	fillIcicleGrid(grid, tiles, selected)
	palette := treemapPalette(isDark)
	lines := make([]string, 0, chartHeight+2)
	lines = append(lines, padOrTrim(header, width))
	lines = append(lines, renderGridRows(grid, palette)...)
	lines = append(lines, padOrTrim(icicleStatusLine(tiles, selected, metric), width))
	return strings.Join(lines, "\n")
}

// filesIcicleTileKeys returns the full path of every icicle tile in
// selection order - the order renderFilesIcicle indexes its selected tile
// by - applying the same size defaults. A node's full path identifies its
// tile across snapshot refreshes, whose metric changes reorder the tiles.
func filesIcicleTileKeys(snap *statsengine.Snapshot, width, height int, metric bubbleMetric) []string {
	if snap == nil {
		return nil
	}
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 18
	}
	tiles, _ := buildIcicleTiles(snap, width, height, metric)
	keys := make([]string, 0, len(tiles))
	for _, tile := range tiles {
		keys = append(keys, tile.node.fullPath)
	}
	return keys
}

func buildIcicleTree(dirs []DirSnapshot) *icicleNode {
	root := &icicleNode{
		name:     "/",
		fullPath: "/",
		children: make(map[string]*icicleNode),
	}
	for _, dir := range dirs {
		metricBytes := dir.BytesRead + dir.BytesWritten
		if dir.IsRemainder() {
			addIcicleRemainder(root, dir, metricBytes)
			continue
		}
		segments := splitIcicleSegments(dir.Dir)
		current := root
		current.accesses += dir.Accesses
		current.bytes += metricBytes
		current.duration += dir.TotalLatencyNs
		currentPath := "/"
		for _, segment := range segments {
			if segment == "" {
				continue
			}
			if currentPath == "/" {
				currentPath = "/" + segment
			} else {
				currentPath = currentPath + "/" + segment
			}
			child := current.children[segment]
			if child == nil {
				child = &icicleNode{
					name:     segment,
					fullPath: currentPath,
					children: make(map[string]*icicleNode),
				}
				current.children[segment] = child
			}
			child.accesses += dir.Accesses
			child.bytes += metricBytes
			child.duration += dir.TotalLatencyNs
			current = child
		}
	}
	return root
}

// addIcicleRemainder adds the remainder row as a root-level leaf next to the
// real top-level directories, so the chart accounts for the traffic of the
// directories outside the engine's top-N instead of silently omitting it.
func addIcicleRemainder(root *icicleNode, dir DirSnapshot, metricBytes uint64) {
	root.accesses += dir.Accesses
	root.bytes += metricBytes
	root.duration += dir.TotalLatencyNs
	root.children[remainderDirKey] = &icicleNode{
		name:      dirDisplayLabel(dir),
		fullPath:  remainderDirKey,
		remainder: true,
		accesses:  dir.Accesses,
		bytes:     metricBytes,
		duration:  dir.TotalLatencyNs,
		children:  map[string]*icicleNode{},
	}
}

// label is the tile text of the node: "root/..." for a directory, the
// "(other: N dirs)" name for the remainder leaf.
func (n *icicleNode) label() string {
	if n.remainder {
		return common.Sanitize(n.name)
	}
	return rootPathLabelFromFSPath(n.fullPath)
}

func splitIcicleSegments(dir string) []string {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if cleaned == "." || cleaned == "/" || cleaned == "" {
		return nil
	}
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" {
		return nil
	}
	return strings.Split(cleaned, "/")
}

func sortedIcicleChildren(node *icicleNode, metric bubbleMetric) []*icicleNode {
	if node == nil || len(node.children) == 0 {
		return nil
	}
	out := make([]*icicleNode, 0, len(node.children))
	for _, child := range node.children {
		out = append(out, child)
	}
	slices.SortFunc(out, func(a, b *icicleNode) int {
		va := icicleValue(a, metric)
		vb := icicleValue(b, metric)
		if va != vb {
			return cmp.Compare(vb, va)
		}
		return cmp.Compare(a.name, b.name)
	})
	return out
}

// layoutIcicle recursively lays out icicle chart tiles for one depth level,
// distributing the available width among nodes proportional to their metric values.
func layoutIcicle(nodes []*icicleNode, x, width, depth, maxDepth, rootSlot int, metric bubbleMetric, out *[]icicleTile) {
	if len(nodes) == 0 || width <= 0 || depth >= maxDepth {
		return
	}
	// Every tile needs at least one cell. With more nodes than cells the
	// per-tile width clamp went negative for the leading (largest) nodes and
	// skipped them, so only the smallest tail was drawn. nodes is sorted
	// largest first (sortedIcicleChildren), so keep the ones that fit.
	if len(nodes) > width {
		nodes = nodes[:width]
	}
	total := icicleNodeTotal(nodes, metric)
	if total == 0 {
		return
	}

	remainingWidth := width
	remainingValue := total
	cursor := x
	for idx, node := range nodes {
		value := icicleValue(node, metric)
		tileWidth := icicleTileWidth(idx, len(nodes), value, remainingWidth, remainingValue)
		if tileWidth <= 0 {
			continue
		}
		colorSlot := rootSlot
		if depth == 0 {
			colorSlot = idx
		}
		*out = append(*out, icicleTile{node: node, depth: depth, x: cursor, w: tileWidth, colorSlot: colorSlot})
		if depth+1 < maxDepth {
			layoutIcicle(sortedIcicleChildren(node, metric), cursor, tileWidth, depth+1, maxDepth, colorSlot, metric, out)
		}
		cursor += tileWidth
		remainingWidth -= tileWidth
		remainingValue -= value
		if remainingWidth <= 0 {
			break
		}
	}
}

// icicleNodeTotal sums the metric values of all nodes in the slice.
func icicleNodeTotal(nodes []*icicleNode, metric bubbleMetric) uint64 {
	total := uint64(0)
	for _, node := range nodes {
		total += icicleValue(node, metric)
	}
	return total
}

// icicleTileWidth computes the pixel width to allocate to the node at idx.
// The last node gets the full remaining width to avoid rounding gaps.
func icicleTileWidth(idx, total int, value uint64, remainingWidth int, remainingValue uint64) int {
	if idx == total-1 {
		return remainingWidth
	}
	tileWidth := int(math.Round(float64(remainingWidth) * float64(value) / float64(remainingValue)))
	minRemaining := total - idx - 1
	if tileWidth < 1 {
		tileWidth = 1
	}
	if tileWidth > remainingWidth-minRemaining {
		tileWidth = remainingWidth - minRemaining
	}
	return tileWidth
}

func fillIcicleGrid(grid [][]gridCell, tiles []icicleTile, selected int) {
	height := len(grid)
	if height == 0 {
		return
	}
	width := len(grid[0])
	if width == 0 {
		return
	}
	for idx, tile := range tiles {
		if tile.depth < 0 || tile.depth >= height {
			continue
		}
		isSelected := idx == selected
		for col := tile.x; col < minInt(width, tile.x+tile.w); col++ {
			if col < 0 {
				continue
			}
			grid[tile.depth][col] = gridCell{
				char:      '█',
				colorSlot: tile.colorSlot,
				bold:      isSelected,
			}
		}
		drawIcicleLabel(grid, tile, isSelected)
	}
}

// drawIcicleLabel writes the node's "root/..." label at the left of its
// tile, fitted into tile.w-1 display cells (one cell of fill stays visible
// as the tile separator) and placed grapheme by grapheme (writeGridLabel) so
// wide CJK/emoji path segments cannot spill into the neighbouring tile.
func drawIcicleLabel(grid [][]gridCell, tile icicleTile, selected bool) {
	height := len(grid)
	if height == 0 || tile.depth < 0 || tile.depth >= height || tile.w <= 1 {
		return
	}
	maxLabel := tile.w - 1
	label := abbreviateLabel(tile.node.label(), maxLabel)
	writeGridLabel(grid[tile.depth], tile.x, label, tile.colorSlot, selected)
}

func icicleStatusLine(tiles []icicleTile, selected int, metric bubbleMetric) string {
	if len(tiles) == 0 {
		return "sel:none"
	}
	selected = clampOffset(selected, len(tiles))
	tile := tiles[selected]
	metricValue := icicleValue(tile.node, metric)
	var metricText string
	switch metric {
	case bubbleMetricBytes:
		metricText = formatBytes(float64(metricValue))
	case bubbleMetricDuration:
		metricText = formatDurationUintNs(metricValue)
	default:
		metricText = fmt.Sprintf("%d", metricValue)
	}
	return fmt.Sprintf(
		"sel:%d/%d %s | %s=%s | accesses=%d | bytes=%s",
		selected+1,
		len(tiles),
		tile.node.label(),
		treemapMetricLabel(metric),
		metricText,
		tile.node.accesses,
		formatBytes(float64(tile.node.bytes)),
	)
}

func icicleValue(node *icicleNode, metric bubbleMetric) uint64 {
	if node == nil {
		return 0
	}
	switch metric {
	case bubbleMetricBytes:
		return node.bytes
	case bubbleMetricDuration:
		return node.duration
	default:
		return node.accesses
	}
}
