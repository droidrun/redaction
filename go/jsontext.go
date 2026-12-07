package redaction

import (
	"slices"
	"sort"
)

type jsonBoundary uint8

const (
	jsonKeyOpen jsonBoundary = iota + 1
	jsonStringClose
	jsonBoolean
)

type jsonTextScan struct {
	boundaries      map[int]jsonBoundary
	tokens, escapes []span
	// containers maps each `{` or `[` to the offset just after its matching bracket.
	containers map[int]int
}

func (t *text) wholeJSON() *jsonTextScan {
	if !t.jsonScanned {
		t.jsonScan = scanJSONText(t)
		t.jsonScanned = true
	}
	return t.jsonScan
}

// scanJSONText validates the whole input, then records token and escape ranges for both consumers.
func scanJSONText(t *text) *jsonTextScan {
	if !validJSONText([]byte(t.mapped)) {
		return nil
	}
	units := t.units
	scan := &jsonTextScan{boundaries: make(map[int]jsonBoundary), containers: make(map[int]int)}
	var open []int
	for start, end := nextJSONToken(units, 0, &scan.escapes); start < len(units); start, end = nextJSONToken(units, end, &scan.escapes) {
		switch units[start] {
		case '{', '[':
			open = append(open, start)
			continue
		case '}', ']':
			scan.containers[open[len(open)-1]] = end
			open = open[:len(open)-1]
			continue
		}
		scan.tokens = append(scan.tokens, span{start, end})
		switch units[start] {
		case '"':
			scan.boundaries[end-1] = jsonStringClose
			after := end
			for after < len(units) && jsonSpace(units[after]) {
				after++
			}
			if after < len(units) && units[after] == ':' {
				scan.boundaries[start] = jsonKeyOpen
			}
		case 't', 'f':
			scan.boundaries[start] = jsonBoolean
		}
	}
	return scan
}

// nextJSONToken returns the next string, scalar or bracket window in validated JSON.
func nextJSONToken(units []uint16, at int, escapes *[]span) (start, end int) {
	for ; at < len(units); at++ {
		switch units[at] {
		case '"':
			end = at + 1
			for units[end] != '"' {
				if units[end] == backslash {
					escapeEnd := end + 2
					if units[end+1] == 'u' {
						escapeEnd += 4
					}
					*escapes = append(*escapes, span{end, escapeEnd})
					end = escapeEnd
				} else {
					end++
				}
			}
			return at, end + 1
		case '{', '[', '}', ']':
			return at, at + 1
		case 't', 'n':
			return at, at + 4
		case 'f':
			return at, at + 5
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			end = at + 1
			for end < len(units) && (digitSet.has(units[end]) || units[end] == '.' || units[end] == 'e' || units[end] == 'E' || units[end] == '-' || units[end] == '+') {
				end++
			}
			return at, end
		}
	}
	return at, at
}

func jsonSpace(c uint16) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// validJSONText checks a whole JSON value without building a tree.
func validJSONText(data []byte) bool {
	p := &parser{data: data}
	p.skipSpace()
	if p.skipValue() != nil {
		return false
	}
	p.skipSpace()
	return p.at == len(data)
}

// jsonHit is a hit grown to the JSON syntax unit it touches.
type jsonHit struct {
	hit
	// content is true for a range inside a string, false for a whole scalar or container value.
	content bool
}

// widenJSONHits grows each hit of a validated source (SPEC 9.1): string content stays content and
// cannot split an escape, a scalar or container becomes the whole value. It reports false when one
// hit spans two values.
func widenJSONHits(units []uint16, hits []hit, scan *jsonTextScan) ([]jsonHit, bool) {
	var widened []jsonHit
	at := 0
	for _, h := range hits {
		for at < len(scan.tokens) && scan.tokens[at].end <= h.start {
			at++
		}
		next, ok := scan.widen(units, h, at)
		if !ok {
			return nil, false
		}
		if next.start == next.end {
			continue
		}
		if last := len(widened) - 1; last >= 0 && next.start <= widened[last].end {
			widened[last].end = max(widened[last].end, next.end)
			continue
		}
		widened = append(widened, next)
	}
	return widened, true
}

// widen grows one hit; at is the first token that ends after the hit starts. An empty result holds
// no value text.
func (s *jsonTextScan) widen(units []uint16, h hit, at int) (jsonHit, bool) {
	if at == len(s.tokens) || s.tokens[at].start > h.start {
		return s.widenSyntax(units, h)
	}
	token := s.tokens[at]
	if units[token.start] != '"' {
		if s.reachesNextToken(token.end, h.end) {
			return jsonHit{}, false
		}
		return jsonHit{hit{h.id, token.start, token.end}, false}, true
	}
	start, end := max(h.start, token.start+1), min(h.end, token.end-1)
	if escape, split := s.splitEscape(start); split {
		start = escape.start
	}
	if escape, split := s.splitEscape(end); split {
		end = escape.end
	}
	return jsonHit{hit{h.id, start, max(start, end)}, true}, true
}

// widenSyntax grows a hit that starts between tokens: at a `{` or `[` it replaces the whole value,
// otherwise it may only hold syntax without a bracket that opens a value.
func (s *jsonTextScan) widenSyntax(units []uint16, h hit) (jsonHit, bool) {
	if close, ok := s.containers[h.start]; ok {
		return jsonHit{hit{h.id, h.start, close}, false}, !s.reachesNextToken(close, h.end)
	}
	if s.reachesNextToken(h.start, h.end) || slices.ContainsFunc(units[h.start:h.end], isJSONOpen) {
		return jsonHit{}, false
	}
	return jsonHit{hit{h.id, h.start, h.start}, true}, true
}

func isJSONOpen(unit uint16) bool { return unit == '{' || unit == '[' }

// reachesNextToken reports whether a hit ending at end reaches the first token at or after valueEnd.
func (s *jsonTextScan) reachesNextToken(valueEnd, end int) bool {
	next := sort.Search(len(s.tokens), func(i int) bool { return s.tokens[i].start >= valueEnd })
	return next < len(s.tokens) && s.tokens[next].start < end
}

// splitEscape returns the escape sequence that has the offset strictly inside it.
func (s *jsonTextScan) splitEscape(at int) (span, bool) {
	index := sort.Search(len(s.escapes), func(i int) bool { return s.escapes[i].start >= at }) - 1
	if index < 0 || s.escapes[index].end <= at {
		return span{}, false
	}
	return s.escapes[index], true
}

// labelValueEnd is where the JSON value that owns a label found at the offset ends: the string the
// label sits in (its content), or the whole value after the label's own key.
func (s *jsonTextScan) labelValueEnd(units []uint16, at int) int {
	index := sort.Search(len(s.tokens), func(i int) bool { return s.tokens[i].start > at }) - 1
	if index < 0 || units[s.tokens[index].start] != '"' || at >= s.tokens[index].end {
		return len(units)
	}
	token := s.tokens[index]
	if at > token.start {
		return token.end - 1
	}
	if end, isKey := s.keyValueEnd(units, token); isKey {
		return end
	}
	return token.end - 1
}

// keyValueEnd is where the value of the member whose key is the token ends; false if the string is
// not a key.
func (s *jsonTextScan) keyValueEnd(units []uint16, token span) (int, bool) {
	value := token.end
	for value < len(units) && jsonSpace(units[value]) {
		value++
	}
	if value == len(units) || units[value] != ':' {
		return 0, false
	}
	value++
	for value < len(units) && jsonSpace(units[value]) {
		value++
	}
	if close, ok := s.containers[value]; ok {
		return close, true
	}
	return s.tokens[sort.Search(len(s.tokens), func(i int) bool { return s.tokens[i].start >= value })].end, true
}

// memberEnd is where the member that the token belongs to ends: a key takes its value with it.
func (s *jsonTextScan) memberEnd(units []uint16, token span) int {
	if units[token.start] != '"' {
		return token.end
	}
	if end, isKey := s.keyValueEnd(units, token); isKey {
		return end
	}
	return token.end
}

// swallowedRegions returns the stretches to scan on their own (SPEC 9.1): a hit that starts inside a
// string stays inside it, and what it ran over runs from that string's closing quote to the end of
// the member the hit ends in. The hits are ordered by start.
func (s *jsonTextScan) swallowedRegions(units []uint16, hits []hit) []span {
	var found []span
	covered := 0
	at := 0
	for _, h := range hits {
		for at < len(s.tokens) && s.tokens[at].end <= h.start {
			at++
		}
		if at == len(s.tokens) || s.tokens[at].start > h.start || units[s.tokens[at].start] != '"' {
			continue
		}
		last := s.tokens[sort.Search(len(s.tokens), func(i int) bool { return s.tokens[i].start >= h.end })-1]
		if last.start < s.tokens[at].end {
			continue
		}
		left := max(s.tokens[at].end, covered)
		right := s.memberEnd(units, last)
		if left >= right {
			continue
		}
		covered = right
		found = append(found, span{left, right})
	}
	return found
}

// sortedByStart is the hits ordered by start; equal starts keep their order.
func sortedByStart(hits []hit) []hit {
	sorted := append([]hit(nil), hits...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].start < sorted[j].start })
	return sorted
}

// spliceJSONText replaces the widened hits of a validated source; only a hit that spans two values
// is unsafe. The hits are those before the merge: each is widened on its own, in order of start.
func (e *engine) spliceJSONText(units []uint16, raw []hit, scan *jsonTextScan) ([]uint16, bool) {
	widened, ok := widenJSONHits(units, sortedByStart(raw), scan)
	if !ok {
		return nil, false
	}
	quoteValues := false
	for _, unit := range units {
		if !jsonSpace(unit) {
			quoteValues = unit == '{' || unit == '['
			break
		}
	}
	var out []uint16
	cursor := 0
	for _, h := range widened {
		out = append(out, units[cursor:h.start]...)
		marker := e.placeholders.readUnits(h.id)
		if h.content || quoteValues {
			encoded := appendString(nil, marker)
			if h.content {
				encoded = encoded[1 : len(encoded)-1]
			}
			marker = decodeUTF8(string(encoded))
		}
		out = append(out, marker...)
		cursor = h.end
	}
	return append(out, units[cursor:]...), true
}
