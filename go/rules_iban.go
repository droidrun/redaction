package redaction

import "encoding/json"

type ibanRule struct {
	lead    *searcher
	group   *unitSet
	lengths map[string]int
}

func (e *engine) newIBAN(b *builder, raw json.RawMessage) (*ibanRule, error) {
	var spec struct {
		Pattern    string `json:"pattern"`
		GroupClass string `json:"groupClass"`
	}
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	lead, group := b.searcher(spec.Pattern), b.class(spec.GroupClass)
	return &ibanRule{lead: lead, group: group, lengths: e.spec.algorithms.IBANLengths}, b.err
}

// scan returns the IBAN-shaped ranges that pass the checksum (SPEC 4.24).
func (r *ibanRule) scan(t *text) []span {
	var found []span
	for from := 0; ; {
		loc := r.lead.find(t, from)
		if loc == nil {
			return found
		}
		start, end := loc[0], loc[1]
		from = end
		if start > 0 && (t.units[start-1] == '-' || t.units[start-1] == '.') {
			continue
		}
		country := [2]byte{byte(t.units[start]) &^ 0x20, byte(t.units[start+1]) &^ 0x20}
		length := r.lengths[string(country[:])]
		if length == 0 {
			continue
		}
		var separator uint16
		if end < t.length() && r.group.has(t.units[end]) {
			separator = t.units[end]
		}
		size := 4
		for size < length && end < t.length() {
			if separator != 0 && size%4 == 0 {
				if t.units[end] != separator || end+1 == t.length() {
					break
				}
				end++
			}
			if unit := t.units[end]; !asciiLetters.has(unit) && !digitSet.has(unit) {
				break
			}
			end++
			size++
		}
		if size != length {
			continue
		}
		if end < t.length() {
			unit := t.units[end]
			if asciiLetters.has(unit) || digitSet.has(unit) || unit == '_' {
				continue
			}
		}
		if validIBAN(t.units[start:end]) {
			found = append(found, span{start, end})
		}
	}
}

func validIBAN(shape []uint16) bool {
	check := 10*(shape[2]-'0') + shape[3] - '0'
	if check < 2 || check > 98 {
		return false
	}
	remainder := 0
	for _, part := range [2][]uint16{shape[4:], shape[:4]} {
		for _, unit := range part {
			switch {
			case digitSet.has(unit):
				remainder = (10*remainder + int(unit-'0')) % 97
			case asciiLetters.has(unit):
				remainder = (100*remainder + int((unit|0x20)-'a') + 10) % 97
			}
		}
	}
	return remainder == 1
}
