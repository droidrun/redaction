package redaction

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

type mnemonicRule struct {
	id               string
	label            *searcher
	nextLabel        *regexp.Regexp
	letters          *letterTable
	token            *unitSet
	lineBreak, gap   *unitSet
	listGap          *unitSet
	blocksBefore     *unitSet
	words            map[string]int
	counts           []int
	minCount         int
	maxCount         int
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
	// Match at the exact item start, keeping one preceding unit for the label's \b.
	nextLabel, err := regexp.Compile(`^(?s:.)(?:` + b.pattern(spec.Label) + `)`)
	if err != nil {
		return nil, errSpecRejected
	}
	data := e.spec.algorithms.Mnemonic
	r := &mnemonicRule{
		id: spec.ID, nextLabel: nextLabel, letters: e.letters,
		label: b.searcher(spec.Label), token: b.class(tokenClass), lineBreak: b.class(spec.LineEnd),
		gap: b.class(spec.GapClass), listGap: b.class("{{MNEMONIC_LIST_GAP}}"), blocksBefore: b.class(spec.IgnoreBeforeClass),
		words: make(map[string]int, len(data.Words)), counts: data.Counts, minWord: unbounded, minCount: unbounded,
		placeholders: e.placeholders,
	}
	for _, count := range data.Counts {
		r.minCount = min(r.minCount, count)
		r.maxCount = max(r.maxCount, count)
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

// Parsed seed fields keep the ASCII-only prefix test, including its budget boundary.
func (r *mnemonicRule) beginsWithWords(length, maxPrefix int, unitAt func(int) uint16) bool {
	limit := min(length, maxPrefix)
	at := 0
	for at < limit && (r.gap.has(unitAt(at)) || r.lineBreak.has(unitAt(at))) {
		at++
	}
	var buffer [8]uint16
	for count := 0; count < seedPrefixWords; count++ {
		word := buffer[:0]
		for at < limit && len(word) < r.maxWord && asciiLetters.has(unitAt(at)) {
			word = append(word, unitAt(at))
			at++
		}
		if !r.isBip39Word(word) || (at < limit && r.token.has(unitAt(at))) {
			return false
		}
		if count+1 < seedPrefixWords {
			for at < limit && (r.listGap.has(unitAt(at)) || r.lineBreak.has(unitAt(at))) {
				at++
			}
		}
	}
	return at < limit || limit == length
}

func (r *mnemonicRule) isBip39Word(word []uint16) bool {
	if len(word) < r.minWord || len(word) > r.maxWord {
		return false
	}
	_, listed := r.words[foldString(word)]
	return listed
}

func (r *mnemonicRule) plainEnd(units []uint16, at, limit int) int {
	for at < limit {
		c := units[at]
		if r.gap.has(c) || c == ',' || c == ';' {
			at++
		} else if c == backslash && at+1 < limit && (units[at+1] == 't' || units[at+1] == 'n' || units[at+1] == 'r') {
			at += 2
		} else {
			break
		}
	}
	return at
}

func (r *mnemonicRule) letterWidth(units []uint16, at int) int {
	if at >= len(units) {
		return 0
	}
	unit := units[at]
	if unit < 128 {
		if asciiLetters.has(unit) {
			return 1
		}
		return 0
	}
	if isHighSurrogate(unit) && at+1 < len(units) && isLowSurrogate(units[at+1]) {
		if r.letters.isLetter(uint32(pairPoint(unit, units[at+1]))) {
			return 2
		}
	} else if r.letters.isLetter(uint32(unit)) {
		return 1
	}
	return 0
}

func (r *mnemonicRule) wordEnd(units []uint16, at, limit int) int {
	for at < limit {
		width := r.letterWidth(units, at)
		if width == 0 {
			break
		}
		at += width
		if at+1 < limit && units[at] == '\'' && r.letterWidth(units, at+1) != 0 {
			at++
		}
	}
	return at
}

func (r *mnemonicRule) innerApostrophe(units []uint16, at int) bool {
	return units[at] == '\'' && !r.letters.passesGuard(units, at) && r.letterWidth(units, at+1) != 0
}

// initialQuoteEnd scans only the first keyed value, not extension words.
func (r *mnemonicRule) initialQuoteEnd(units []uint16, start, limit int, quote uint16) int {
	for at := start; at < limit; at++ {
		c := units[at]
		if c == backslash {
			at++
			continue
		}
		if c == '"' || (c == quote && !r.innerApostrophe(units, at)) {
			return at
		}
	}
	return limit
}

func (r *mnemonicRule) followedByAssignment(units []uint16, at int) bool {
	for at < len(units) {
		// Only lookahead can cross a line break; scanning is still bounded.
		if r.gap.has(units[at]) || r.lineBreak.has(units[at]) {
			at++
			continue
		}
		switch units[at] {
		case '"', '\'', backslash, ']', '.', '!', '?':
			at++
			continue
		}
		break
	}
	return at < len(units) && (units[at] == ':' || units[at] == '=')
}

// Bound heuristic lookahead in raw text, where adjacent wrappers could each start a key.
const mnemonicKeyLookahead = 256

var mnemonicKeyTail = regexp.MustCompile(`^(?:[-.][\p{L}0-9_-]+|\."[^"\r\n]*"|["'\]]?\[(?:[^\[\]\r\n]|\[[^\]\r\n]*\])*\])*[ \t\r\n\x{2028}\x{2029}"'\\\].!?]*[:=]`)

// quotedKey checks an apparent key, allowing escaped quotes inside serialized notes.
func (r *mnemonicRule) quotedKey(units []uint16, at int, quote uint16) bool {
	units = units[:min(len(units), at+mnemonicKeyLookahead)]
	for at < len(units) && !r.lineBreak.has(units[at]) {
		escaped := units[at] == backslash
		if escaped {
			at++
			if at == len(units) || units[at] == '\r' || units[at] == '\n' || (quote == '\'' && units[at] == '"') {
				return false
			}
		}
		if units[at] == quote {
			next := runEnd(units, at+1, r.gap, unbounded)
			if escaped && next < len(units) && (units[next] == ',' || units[next] == ';') {
				return false
			}
			for next < len(units) && (r.lineBreak.has(units[next]) || r.gap.has(units[next])) {
				next++
			}
			if next < len(units) && (units[next] == ':' || units[next] == '=') {
				return true
			}
			if !escaped {
				return false
			}
		}
		at++
	}
	return false
}

// scanWords extends a keyed match over whole words, leaving structural gaps untouched.
func (r *mnemonicRule) scanWords(t *text, at, limit int, parts []span, boundaries map[int]jsonBoundary) []span {
	units := t.units
	for at < limit {
		var prior uint16
		if at > 0 {
			prior = units[at-1]
		}
		at = r.plainEnd(units, at, limit)
		for at < limit && mnemonicStructure(units[at]) {
			if boundaries[at] == jsonKeyOpen {
				return parts
			}
			prior = units[at]
			at = r.plainEnd(units, at+1, limit)
		}
		atLabel := at > 0 && r.nextLabel.MatchString(t.mapped[t.byteAt(at-1):])
		if at >= limit || boundaries[at] == jsonBoolean || atLabel {
			break
		}
		end := r.wordEnd(units, at, limit)
		if !r.isBip39Word(units[at:end]) {
			break
		}
		var next uint16
		if end < len(units) {
			next = units[end]
		}
		if end < limit && r.plainEnd(units, end, limit) == end && !mnemonicStructure(next) && !mnemonicPunctuation(next) {
			break
		}
		if next == '.' && end+1 < len(units) && (r.letterWidth(units, end+1) != 0 || digitSet.has(units[end+1]) || units[end+1] == '_') {
			break
		}
		keyLimit := min(len(units), end+mnemonicKeyLookahead)
		if r.followedByAssignment(units, end) || (next != 0 && strings.ContainsRune(`.-[]"'`, rune(next)) && mnemonicKeyTail.MatchString(t.mapped[t.byteAt(end):t.byteAt(keyLimit)])) || ((prior == '"' || prior == '\'') && r.quotedKey(units, at, prior)) {
			break
		}
		parts = append(parts, span{at, end})
		at = end
	}
	return parts
}

func mnemonicPunctuation(c uint16) bool { return c == '.' || c == '!' || c == '?' || c == '…' }

func mnemonicStructure(c uint16) bool {
	switch c {
	case '"', '\'', backslash, '[', ']', '(', ')', '{', '}':
		return true
	}
	return false
}

// ordinaryEnd scans the named-value fallback (e.g. a URL or a backup name).
func (r *mnemonicRule) ordinaryEnd(t *text, start, limit int) int {
	units := t.units
	end := start
	for at := start; at < limit; {
		from := at
		if from != start && r.nextLabel.MatchString(t.mapped[t.byteAt(from-1):]) {
			break
		}
	atom:
		for at < limit && !r.gap.has(units[at]) {
			switch units[at] {
			case ',', ';', '{', '}', '[', ']', '(', ')', '"', backslash:
				break atom
			case '\'':
				if !r.innerApostrophe(units, at) {
					break atom
				}
			case ':', '=':
				if from != start {
					break atom
				}
			}
			at++
		}
		if at == from || (from != start && ((at < len(units) && units[at] == '[') || r.followedByAssignment(units, at))) {
			break
		}
		end = at
		at = runEnd(units, at, r.gap, limit-at)
	}
	return end
}

// bip39Run counts the BIP39 words from start, separated by spaces or tabs, at most maxCount+1.
// It returns the count and the end of the last word.
func (r *mnemonicRule) bip39Run(units []uint16, start, limit int) (int, int) {
	at, end, count := start, start, 0
	for at < limit && count <= r.maxCount {
		stop := r.wordEnd(units, at, limit)
		if stop == at || !r.isBip39Word(units[at:stop]) {
			break
		}
		count++
		end = stop
		at = runEnd(units, stop, r.gap, limit-stop)
		if at == stop {
			break
		}
	}
	return count, end
}

// endsSentence reports `.`, `!` or `?` at mark, then the limit, or space and a word whose first
// letter run is not a BIP39 word.
func (r *mnemonicRule) endsSentence(units []uint16, mark, limit int) bool {
	if mark >= limit || (units[mark] != '.' && units[mark] != '!' && units[mark] != '?') {
		return false
	}
	after := runEnd(units, mark+1, r.gap, limit-mark-1)
	if after >= limit {
		return true
	}
	if after == mark+1 {
		return false
	}
	stop := r.wordEnd(units, after, limit)
	if stop == after {
		return false
	}
	head := units[after:stop]
	if apostrophe := slices.Index(head, '\''); apostrophe >= 0 {
		head = head[:apostrophe]
	}
	return !r.isBip39Word(head)
}

// sentenceEnd returns the end of a supported-length BIP39 run that ends a sentence, or -1 (SPEC 4.25).
func (r *mnemonicRule) sentenceEnd(units []uint16, start, limit int) int {
	count, end := r.bip39Run(units, start, limit)
	if slices.Contains(r.counts, count) && r.endsSentence(units, end, limit) {
		return end
	}
	return -1
}

func mnemonicJSONNonString(raw string) bool {
	if digitSet.has(uint16(raw[0])) || raw[0] == '{' || raw[0] == '-' {
		return true
	}
	if rest, ok := strings.CutPrefix(raw, "null"); ok {
		if rest == "" {
			return true
		}
		switch rest[0] {
		case ' ', '\t', '\r', '\n', ',', '}', ']':
			return true
		}
	}
	return false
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
	units := t.units
	var found, parts []span
	lineEnd, queryEnd := -1, -1
	nextSelected := 0
	for from := 0; ; {
		loc := r.label.find(t, from)
		if loc == nil {
			break
		}
		start := loc[1]
		from = start
		if r.blocksBefore.hasAt(units, loc[0]-1) {
			continue
		}
		json := t.wholeJSON()
		var boundaries map[int]jsonBoundary
		if json != nil {
			boundaries = json.boundaries
		}
		if lineEnd < start {
			lineEnd = start
			for lineEnd < t.length() && !r.lineBreak.has(units[lineEnd]) {
				lineEnd++
			}
		}
		seed := foldString(units[loc[2]:loc[3]])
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
		limit := lineEnd
		if loc[0] > 0 && (units[loc[0]-1] == '?' || units[loc[0]-1] == '&') {
			if queryEnd < start {
				queryEnd = start
				for queryEnd < limit && units[queryEnd] != '&' && units[queryEnd] != '#' {
					queryEnd++
				}
			}
			limit = queryEnd
		}
		if json != nil {
			limit = min(limit, json.labelValueEnd(units, loc[0]))
		}
		if start >= limit {
			continue
		}
		assignment := runEnd(units, loc[3], r.gap, valueStart-loc[3])
		jsonKey := units[loc[2]] == '"' && units[assignment] == ':' && units[assignment+1] != '='
		parts = parts[:0]
		extraWords := 0
		switch {
		case boundaries[start] == jsonBoolean || (loc[4] < 0 && jsonKey && mnemonicJSONNonString(t.mapped[t.byteAt(start):])):
			continue
		case loc[4] >= 0 && boundaries[valueStart-1] != jsonStringClose:
			quote := units[loc[4]]
			close := r.initialQuoteEnd(units, start, limit, quote)
			end := close
			closed := close < len(units) && units[close] == quote
			if !closed {
				end = r.ordinaryEnd(t, start, close)
			}
			trimmed := end
			for trimmed > start && units[trimmed-1] == backslash {
				trimmed--
			}
			if isSeed {
				parts = r.scanWords(t, start, trimmed, parts, boundaries)
				extraWords = max(0, len(parts)-1)
				if len(parts) == 0 {
					trimmed = start
				}
				parts = parts[:0]
			}
			if runEnd(units, start, r.gap, trimmed-start) < trimmed {
				parts = append(parts, span{start, trimmed})
			}
			start = end
			if closed {
				start = close + 1
			}
		case loc[4] < 0 && !isSeed && !mnemonicStructure(units[start]) && r.plainEnd(units, start, limit) == start:
			if start > valueStart && r.endsSentence(units, start, limit) {
				continue
			}
			end := r.sentenceEnd(units, start, limit)
			if end < 0 {
				end = r.ordinaryEnd(t, start, limit)
			}
			if r.isBip39Word(units[start:r.wordEnd(units, start, limit)]) {
				for end > start && (r.gap.has(units[end-1]) || mnemonicPunctuation(units[end-1])) {
					end--
				}
			}
			if end > start {
				parts = append(parts, span{start, end})
				start = end
			}
		}
		parts = r.scanWords(t, start, limit, parts, boundaries)

		if len(parts) != 0 && (!isSeed || len(parts)+extraWords >= seedPrefixWords) {
			joined := parts[0]
			for _, next := range parts[1:] {
				if r.plainEnd(units, joined.end, next.start) != next.start {
					found = append(found, joined)
					joined.start = next.start
				}
				joined.end = next.end
			}
			found = append(found, joined)
			from = joined.end
		}
	}
	if t.length() < r.minPhrase {
		return found
	}
	if len(selected) != 0 || len(found) != 0 {
		units := append([]uint16(nil), t.units...)
		cursor := 0
		for other, keyed := 0, 0; other < len(selected) || keyed < len(found); {
			var start, end int
			if other < len(selected) && (keyed == len(found) || selected[other].start <= found[keyed].start) {
				start, end = selected[other].start, selected[other].end
				other++
			} else {
				start, end = found[keyed].start, found[keyed].end
				keyed++
			}
			if end > cursor {
				clear(units[max(cursor, start):end])
				cursor = end
			}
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
