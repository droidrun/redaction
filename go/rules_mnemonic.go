package redaction

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
)

type mnemonicRule struct {
	id               string
	label            *searcher
	token            *unitSet
	lineBreak, gap   *unitSet
	blocksBefore     *unitSet
	words            map[string]int
	counts           []int
	minCount         int
	minWord, maxWord int
	minPhrase        int
	placeholders     *placeholders
}

func (e *engine) newMnemonic(b *builder, raw json.RawMessage) (*mnemonicRule, error) {
	var spec struct {
		ID                string `json:"id"`
		Label             string `json:"label"`
		Pattern           string `json:"pattern"`
		LineEnd           string `json:"lineEnd"`
		GapClass          string `json:"gapClass"`
		IgnoreBeforeClass string `json:"ignoreBeforeClass"`
	}
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	// This pattern tokenizes maximal identifier runs. Scan the class directly, with no
	// regexp restart or submatch allocation for each word in an ordinary log line.
	tokenClass, ok := strings.CutSuffix(b.pattern(spec.Pattern), "+")
	if !ok {
		return nil, errSpecRejected
	}
	data := e.spec.algorithms.Mnemonic
	r := &mnemonicRule{
		id:    spec.ID,
		label: b.searcher(spec.Label), token: b.class(tokenClass), lineBreak: b.class(spec.LineEnd),
		gap: b.class(spec.GapClass), blocksBefore: b.class(spec.IgnoreBeforeClass),
		words: make(map[string]int, len(data.Words)), counts: data.Counts, minWord: unbounded, minCount: unbounded,
		placeholders: e.placeholders,
	}
	for _, count := range data.Counts {
		r.minCount = min(r.minCount, count)
	}
	for index, word := range data.Words {
		r.words[word] = index
		r.minWord = min(r.minWord, len(word))
		r.maxWord = max(r.maxWord, len(word))
	}
	if len(data.Words) == 0 || len(data.Counts) == 0 {
		return nil, errSpecRejected
	}
	r.minPhrase = r.minCount*(r.minWord+1) - 1
	return r, b.err
}

// Only ASCII units can be tokens or gaps, so a UTF-8 byte is also safe here:
// a non-ASCII byte stops the prefix just like a non-ASCII UTF-16 unit.
func (r *mnemonicRule) beginsWithWords(length, maxPrefix int, unitAt func(int) uint16) bool {
	var buffer [8]uint16
	end := min(length, maxPrefix)
	at := 0
	for i := 0; i < 3; i++ {
		gapStart := at
		for at < end && r.gap.has(unitAt(at)) {
			at++
		}
		if i > 0 && at == gapStart {
			return false
		}
		word := buffer[:0]
		for at < end {
			unit := unitAt(at)
			if !r.token.has(unit) {
				break
			}
			if len(word) == r.maxWord {
				return false
			}
			word = append(word, unit)
			at++
		}
		// A budget boundary is not a token boundary.
		if len(word) < r.minWord || (at == end && end < length) {
			return false
		}
		if _, ok := r.words[foldString(word)]; !ok {
			return false
		}
	}
	return true
}

func validBIP39Checksum(words []int) bool {
	checksum := len(words) / 3
	bits := 11*len(words) - checksum
	var entropy [32]byte
	for bit := 0; bit < bits; bit++ {
		entropy[bit/8] |= byte((words[bit/11]>>(10-bit%11))&1) << (7 - bit%8)
	}
	digest := sha256.Sum256(entropy[:bits/8])
	return int(digest[0]>>(8-checksum)) == words[len(words)-1]&((1<<checksum)-1)
}

func (r *mnemonicRule) scan(t *text, selected []hit) []span {
	var found []span
	lineEnd, queryEnd := -1, -1
	nextSelected := 0
	for from := 0; ; {
		loc := r.label.find(t, from)
		if loc == nil {
			break
		}
		start := loc[1]
		from = start
		if r.blocksBefore.hasAt(t.units, loc[0]-1) {
			continue
		}
		if lineEnd < start {
			lineEnd = start
			for lineEnd < t.length() && !r.lineBreak.has(t.units[lineEnd]) {
				lineEnd++
			}
		}
		seed := foldString(t.units[loc[2]:loc[3]])
		isSeed := seed == "seed" || seed == `"seed"` || seed == "'seed'"
		for {
			next := r.placeholders.endAt(t, start)
			if isSeed {
				for nextSelected < len(selected) && selected[nextSelected].end <= start {
					nextSelected++
				}
				if nextSelected < len(selected) {
					h := selected[nextSelected]
					if h.start == start && h.end <= lineEnd {
						next = max(next, h.end)
					}
				}
			}
			if next < 0 || next > lineEnd {
				break
			}
			start = next
		}
		if isSeed && !r.beginsWithWords(lineEnd-start, unbounded, func(at int) uint16 { return t.units[start+at] }) {
			continue
		}
		limit := lineEnd
		if loc[0] > 0 && (t.units[loc[0]-1] == '?' || t.units[loc[0]-1] == '&') {
			if queryEnd < start {
				queryEnd = start
				for queryEnd < limit && t.units[queryEnd] != '&' && t.units[queryEnd] != '#' {
					queryEnd++
				}
			}
			limit = queryEnd
		}
		close := -1
		if loc[4] >= 0 {
			close = closingQuote(t.units, start, t.units[loc[4]], 0, limit)
		}
		end := limit
		if close >= 0 {
			end = close
		}
		if close < 0 {
			for at := start; at < end; at++ {
				switch t.units[at] {
				case ',', '}', ']', ';':
					end = at
				}
			}
		}
		if start < end && runEnd(t.units, start, r.gap, end-start) < end {
			found = append(found, span{start, end})
			from = end
		}
	}
	if t.length() < r.minPhrase {
		return found
	}
	if len(selected) != 0 || len(found) != 0 {
		units := append([]uint16(nil), t.units...)
		for _, h := range selected {
			clear(units[h.start:h.end])
		}
		for _, s := range found {
			clear(units[s.start:s.end])
		}
		t = newText(units)
	}
	var words []int
	var spans []span
	flush := func() {
		for _, count := range r.counts {
			if len(words) == count {
				found = append(found, span{spans[0].start, spans[len(spans)-1].end})
				words, spans = words[:0], spans[:0]
				return
			}
		}
		for at := 0; at+r.minCount <= len(words); at++ {
			for _, count := range r.counts {
				if at+count <= len(words) && validBIP39Checksum(words[at:at+count]) {
					found = append(found, span{spans[at].start, spans[at+count-1].end})
				}
			}
		}
		words, spans = words[:0], spans[:0]
	}
	folded := t.foldedText()
	for at := 0; at < t.length(); {
		if !r.token.has(t.units[at]) {
			at++
			continue
		}
		next := runEnd(t.units, at, r.token, unbounded)
		length := next - at
		var index int
		var listed bool
		if length >= r.minWord && length <= r.maxWord {
			index, listed = r.words[folded[t.byteAt(at):t.byteAt(next)]]
		}
		if len(spans) > 0 && (!listed || runEnd(t.units, spans[len(spans)-1].end, r.gap, at-spans[len(spans)-1].end) != at) {
			flush()
		}
		if listed {
			words = append(words, index)
			spans = append(spans, span{at, next})
		}
		at = next
	}
	flush()
	return found
}
