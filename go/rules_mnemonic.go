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
	listGap          *unitSet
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
		gap: b.class(spec.GapClass), listGap: b.class("{{MNEMONIC_LIST_GAP}}"), blocksBefore: b.class(spec.IgnoreBeforeClass),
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

const seedPrefixWords = 3

// Only ASCII units can be tokens or gaps, so this also accepts a UTF-8 byte
// reader for fields: non-ASCII bytes stop the scan like non-ASCII UTF-16 units.
func (r *mnemonicRule) bip39WordEnd(start, limit, length int, unitAt func(int) uint16) int {
	var buffer [8]uint16
	at := start
	word := buffer[:0]
	for at < limit && len(word) < r.maxWord {
		unit := unitAt(at)
		if !asciiLetters.has(unit) {
			break
		}
		word = append(word, unit)
		at++
	}
	if len(word) < r.minWord || (at < length && r.token.has(unitAt(at))) {
		return start
	}
	if _, ok := r.words[foldString(word)]; !ok {
		return start
	}
	return at
}

// bip39Prefix counts leading words and includes any trailing list gaps unless maxWords is reached.
func (r *mnemonicRule) bip39Prefix(start, limit, length, maxWords int, unitAt func(int) uint16) (end, count int) {
	end = start
	for end < limit && r.gap.has(unitAt(end)) {
		end++
	}
	for end < limit {
		wordEnd := r.bip39WordEnd(end, limit, length, unitAt)
		if wordEnd == end {
			break
		}
		end = wordEnd
		count++
		if count == maxWords {
			break
		}
		for end < limit && r.listGap.has(unitAt(end)) {
			end++
		}
	}
	return end, count
}

func (r *mnemonicRule) beginsWithWords(length, maxPrefix int, unitAt func(int) uint16) bool {
	limit := min(length, maxPrefix)
	end, count := r.bip39Prefix(0, limit, limit, seedPrefixWords, unitAt)
	// A field budget boundary is not a token boundary.
	return count == seedPrefixWords && (end < limit || limit == length)
}

func mnemonicValueStop(unit uint16) bool {
	return unit == ',' || unit == '}' || unit == ']' || unit == ';'
}

// enclosingStrings records bounds only at label starts. Later closers fill the shared bounds.
func (r *mnemonicRule) enclosingStrings(t *text) map[int]*int {
	type frame struct {
		key int // two quote styles per escape layer
		end int
	}
	var bounds map[int]*int
	var stack []*frame
	var active map[int]*frame
	match := r.label.find(t, 0)
	units := t.units
	for at := 0; at < len(units) && (match != nil || len(stack) != 0); {
		start, layer := at, 0
		unit := units[at]
		at++
		if unit == backslash {
			for at < len(units) && units[at] == backslash {
				at++
			}
			if at == len(units) || (units[at] != '\'' && units[at] != '"') {
				continue
			}
			// Each serialization doubles the original slash run and adds one escape.
			for n := at - start; n%2 != 0; n = (n - 1) / 2 {
				layer++
			}
			unit = units[at]
			at++
		}
		newline := r.lineBreak.has(unit)
		if !newline && unit != '\'' && unit != '"' {
			continue
		}
		for match != nil && match[0] < at {
			if len(stack) != 0 {
				if bounds == nil {
					bounds = make(map[int]*int)
				}
				bounds[match[0]] = &stack[len(stack)-1].end
			}
			match = r.label.find(t, match[1])
		}
		key := 2 * layer
		if unit == '\'' {
			key++
		}
		if closing := active[key]; newline || closing != nil {
			for len(stack) != 0 {
				last := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				last.end = start
				delete(active, last.key)
				if !newline && last == closing {
					break
				}
			}
			continue
		}
		if len(stack) != 0 && layer < stack[len(stack)-1].key/2 {
			continue
		}
		if unit == '\'' && r.token.hasAt(units, start-1) {
			continue
		}
		opened := &frame{key: key, end: len(units)}
		stack = append(stack, opened)
		if active == nil {
			active = make(map[int]*frame)
		}
		active[key] = opened
	}
	return bounds
}

func mnemonicQuoteEnd(units []uint16, from int, quote uint16, limit int) (content, raw int) {
	content = closingQuote(units, from, quote, 0, limit)
	if content < 0 {
		return -1, -1
	}
	// The preceding even backslash run is not part of the redactable content.
	raw = content
	for raw < limit && units[raw] == backslash {
		raw++
	}
	return content, raw + 1
}

// fieldPathEnd reads adjacent path components as one possible key.
func (r *mnemonicRule) fieldPathEnd(units []uint16, at, limit int) int {
	atom := func(from int) int {
		if from < limit && (units[from] == '\'' || units[from] == '"') {
			if _, end := mnemonicQuoteEnd(units, from+1, units[from], limit); end >= 0 {
				return end
			}
			return from
		}
		end := from
		for end < limit && !r.listGap.has(units[end]) {
			switch units[end] {
			case '.', '{', '}', ':', '=':
				return end
			}
			end++
		}
		return end
	}
	end, depth := atom(at), 0
	for end < limit {
		switch units[end] {
		case '[':
			depth++
			end = atom(runEnd(units, end+1, r.gap, limit-end-1))
		case '.':
			end = atom(end + 1)
		default:
			if depth == 0 {
				return end
			}
			close := runEnd(units, end, r.gap, limit-end)
			if close == limit || units[close] != ']' {
				return end
			}
			depth--
			end = close + 1
		}
	}
	return end
}

// keyedRanges lexes whole quoted items or bare tokens. Only syntax outside an item can end the list.
func (r *mnemonicRule) keyedRanges(units []uint16, start, limit int, initialQuote uint16, jsonKey, seed bool) []span {
	if start >= limit {
		return nil
	}
	unitAt := func(i int) uint16 { return units[i] }
	if seed {
		// Reject before seeking an item end; this probe is necessary, not a boundary check.
		prefixStart := runEnd(units, start, r.listGap, limit-start)
		if _, count := r.bip39Prefix(prefixStart, limit, len(units), seedPrefixWords, unitAt); count < seedPrefixWords {
			return nil
		}
	}
	jsonArray := jsonKey && initialQuote == 0 && units[start] == '['
	var parts []span
	depth, maxDepth, count := 0, 0, 0
	end := start
	list, ordinary := false, false
	checkedThrough := start
	var lastQuote uint16
items:
	for at := start; at < limit; {
		unit := units[at]
		firstQuote := at == start && initialQuote != 0
		if !firstQuote {
			if r.gap.has(unit) {
				at = runEnd(units, at, r.gap, limit-at)
				continue
			}
		}
		var quote uint16
		itemStart := at
		if firstQuote {
			quote = initialQuote
		} else if unit == '\'' || unit == '"' {
			quote = unit
			itemStart++
			// An escaped quote is not a new wrapper.
			slash := at
			for slash > start && units[slash-1] == backslash {
				slash--
			}
			if (at-slash)%2 != 0 {
				break
			}
		}
		if at > start && at >= checkedThrough && unit != ',' && unit != ';' && unit != ']' {
			checkedThrough = r.fieldPathEnd(units, at, limit)
			op := runEnd(units, checkedThrough, r.gap, limit-checkedThrough)
			if checkedThrough > at && op < limit && (units[op] == ':' || units[op] == '=') {
				break
			}
		}
		if !firstQuote {
			switch unit {
			case ',', ';', '[', ']':
				if ordinary || (unit == ']' && depth == 0) {
					break items
				}
				list = true
				at++
				if unit == '[' {
					depth++
					maxDepth = max(maxDepth, depth)
				} else if unit == ']' {
					depth--
					if depth == 0 {
						end = at
						if jsonArray {
							break items
						}
					}
				}
				continue
			}
		}
		if (jsonArray && quote != '"') || (quote == 0 && initialQuote != 0 && len(parts) == 1 && !list) {
			break
		}
		itemEnd, next := itemStart, itemStart
		if quote != 0 {
			itemEnd, next = mnemonicQuoteEnd(units, itemStart, quote, limit)
			if itemEnd < 0 {
				if !firstQuote {
					break
				}
				initialQuote = 0
				continue
			}
		} else {
			for itemEnd < limit {
				u := units[itemEnd]
				if r.listGap.has(u) || u == '{' || u == '}' || (at != start && (u == ':' || u == '=')) {
					break
				}
				itemEnd++
			}
			if itemEnd == itemStart {
				break
			}
			next = itemEnd
		}
		prefixEnd, words := r.bip39Prefix(itemStart, itemEnd, len(units), unbounded, unitAt)
		terminal := false
		if quote == 0 && words > 0 && prefixEnd < itemEnd {
			i := prefixEnd
			for i < itemEnd && (units[i] == '.' || units[i] == '!' || units[i] == '?' || units[i] == ')' || units[i] == '…') {
				i++
			}
			if i == itemEnd {
				terminal = true
				next, itemEnd = prefixEnd, prefixEnd
			}
		}
		if prefixEnd != itemEnd || words == 0 {
			if (!firstQuote && (list || initialQuote != 0 || (quote != 0 && !ordinary))) ||
				runEnd(units, itemStart, r.gap, itemEnd-itemStart) == itemEnd {
				break
			}
			ordinary = true
		}
		parts = append(parts, span{itemStart, itemEnd})
		count += words
		lastQuote = quote
		end, at = next, next
		if terminal || (firstQuote && (ordinary || jsonKey)) {
			break
		}
	}
	if len(parts) == 0 || (seed && count < seedPrefixWords) {
		return nil
	}
	last := parts[len(parts)-1].end
	if jsonArray {
		// A fully accepted flat array can be reduced to one string without dropping its quotes or brackets.
		if depth == 0 && maxDepth == 1 {
			parts[0].end = last
			return parts[:1]
		}
		return parts
	}
	if depth != 0 {
		return parts
	}
	if initialQuote == 0 {
		parts[0] = span{start, end}
		return parts[:1]
	}
	if lastQuote == initialQuote && units[end-1] == initialQuote {
		parts[0] = span{start, last}
		return parts[:1]
	}
	return parts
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
	enclosing := r.enclosingStrings(t)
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
		valueStart := start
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
		if start != valueStart && (start == t.length() || mnemonicValueStop(t.units[start])) {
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
		if bound := enclosing[loc[0]]; bound != nil {
			limit = min(limit, *bound)
		}
		var quote uint16
		if loc[4] >= 0 {
			quote = t.units[loc[4]]
		}
		assignment := runEnd(t.units, loc[3], r.gap, valueStart-loc[3])
		jsonKey := t.units[loc[2]] == '"' && t.units[assignment] == ':' &&
			(assignment+1 == t.length() || t.units[assignment+1] != '=') &&
			(quote == '"' || (quote == 0 && valueStart < t.length() && t.units[valueStart] == '['))
		if ranges := r.keyedRanges(t.units, start, limit, quote, jsonKey, isSeed); len(ranges) != 0 {
			found = append(found, ranges...)
			from = ranges[len(ranges)-1].end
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
