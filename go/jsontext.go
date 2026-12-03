package redaction

type jsonBoundary uint8

const (
	jsonKeyOpen jsonBoundary = iota + 1
	jsonStringClose
	jsonBoolean
)

type jsonTextScan struct {
	boundaries      map[int]jsonBoundary
	tokens, escapes []span
}

func (t *text) wholeJSON(scan func(*text) *jsonTextScan) *jsonTextScan {
	if !t.jsonScanned {
		t.jsonScan = scan(t)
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
	scan := &jsonTextScan{boundaries: make(map[int]jsonBoundary)}
	for start, end := nextJSONToken(units, 0, &scan.escapes); start < len(units); start, end = nextJSONToken(units, end, &scan.escapes) {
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

// nextJSONToken returns the next string or scalar window in validated JSON.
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

// spliceJSONText handles a validated source: string-content hits cannot split an
// escape, and scalar hits must match a complete token. All others cross syntax.
func (e *engine) spliceJSONText(units []uint16, hits []hit, scan *jsonTextScan) ([]uint16, bool) {
	var out []uint16
	next, cursor, escapeAt := 0, 0, 0
	for _, token := range scan.tokens {
		if next == len(hits) {
			break
		}
		start, at := token.start, token.end
		inString := units[start] == '"'
		if inString {
			start++
			at--
		}

		for next < len(hits) && hits[next].start < at {
			h := hits[next]
			if h.start < start || h.end > at || (!inString && (h.start != start || h.end != at)) {
				return nil, false
			}
			for escapeAt < len(scan.escapes) && scan.escapes[escapeAt].end <= h.start {
				escapeAt++
			}
			for escapeAt < len(scan.escapes) && scan.escapes[escapeAt].start < h.end {
				escape := scan.escapes[escapeAt]
				if escape.start < h.start || h.end < escape.end {
					return nil, false
				}
				escapeAt++
			}

			out = append(out, units[cursor:h.start]...)
			placeholder := appendString(nil, e.placeholders.readUnits(h.id))
			if inString {
				placeholder = placeholder[1 : len(placeholder)-1]
			}
			out = append(out, decodeUTF8(string(placeholder))...)
			cursor = h.end
			next++
		}
	}
	if next != len(hits) {
		return nil, false
	}
	return append(out, units[cursor:]...), true
}
