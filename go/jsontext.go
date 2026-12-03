package redaction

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

// jsonStringSpans enumerates string contents and escapes after validation.
func jsonStringSpans(units []uint16) (strings, escapes []span) {
	strings = []span{} // Non-nil even when this JSON text contains no strings.
	start := -1
	for at := 0; at < len(units); at++ {
		switch units[at] {
		case '"':
			if start < 0 {
				start = at + 1
			} else {
				strings = append(strings, span{start, at})
				start = -1
			}
		case backslash:
			end := at + 2
			if units[at+1] == 'u' {
				end += 4
			}
			escapes = append(escapes, span{at, end})
			at = end - 1
		}
	}
	return strings, escapes
}

// spliceJSONStrings replaces only complete ranges inside the original JSON strings.
func (e *engine) spliceJSONStrings(units []uint16, hits []hit, strings, escapes []span) ([]uint16, bool) {
	var out []uint16
	cursor, nextString, nextEscape := 0, 0, 0
	for _, h := range hits {
		for nextString < len(strings) && strings[nextString].end < h.start {
			nextString++
		}
		if nextString == len(strings) || h.start < strings[nextString].start || h.end > strings[nextString].end {
			return nil, false
		}
		for nextEscape < len(escapes) && escapes[nextEscape].start < h.end {
			esc := escapes[nextEscape]
			if (esc.start < h.start && h.start < esc.end) || (esc.start < h.end && h.end < esc.end) {
				return nil, false
			}
			nextEscape++
		}
		out = append(out, units[cursor:h.start]...)
		placeholder := appendString(nil, e.placeholders.readUnits(h.id))
		out = append(out, decodeUTF8(string(placeholder[1:len(placeholder)-1]))...)
		cursor = h.end
	}
	return append(out, units[cursor:]...), true
}
