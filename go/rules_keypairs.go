package redaction

import "encoding/json"

type keyPairsSpec struct {
	Label            string   `json:"label"`
	ValueLimit       int      `json:"valueLimit"`
	PlainChar        string   `json:"plainChar"`
	EscapeStop       string   `json:"escapeStop"`
	IdentChar        string   `json:"identChar"`
	LabelLookback    int      `json:"labelLookback"`
	KeyChar          string   `json:"keyChar"`
	KeyMax           int      `json:"keyMax"`
	GapClass         string   `json:"gapClass"`
	QuoteChar        string   `json:"quoteChar"`
	DigitClass       string   `json:"digitClass"`
	StandInMinLength int      `json:"standInMinLength"`
	KeptMaxLength    int      `json:"keptMaxLength"`
	SchemeWords      []string `json:"schemeWords"`
	SchemeKeys       []string `json:"schemeKeys"`
	OpenChar         string   `json:"openChar"`
	CloseChar        string   `json:"closeChar"`
	BlockChar        string   `json:"blockChar"`
	MarkChar         string   `json:"markChar"`
	BreakChar        string   `json:"breakChar"`
	IndentChar       string   `json:"indentChar"`
}

// keyPairs is SPEC 4.18: `key: value` pairs decided by the key verdict of SPEC 6, the one that decides
// JSON keys, with the short values and kept values of strict.
type keyPairs struct {
	e          *engine
	search     *searcher
	valueLimit int
	run        runClasses
	ident      *unitSet
	keyChar    *unitSet
	keyMax     int
	lookback   int
	gap        *unitSet
	quote      *unitSet
	digit      *unitSet
	standInMin int
	keptMax    int
	status     map[string]bool
	schemeWord map[string]bool
	schemeKey  map[string]bool
	open       *unitSet
	close      *unitSet
	blockStart *unitSet
	blockMark  *unitSet
	lineBreak  *unitSet
	indent     *unitSet
}

func (e *engine) newKeyPairs(b *builder, raw json.RawMessage) (scanner, error) {
	var spec keyPairsSpec
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	return &keyPairs{
		e:          e,
		search:     b.searcher(spec.Label),
		valueLimit: spec.ValueLimit,
		run:        runClasses{plain: b.class(spec.PlainChar), stop: b.class(spec.EscapeStop)},
		ident:      b.class(spec.IdentChar),
		keyChar:    b.class(spec.KeyChar),
		keyMax:     spec.KeyMax,
		lookback:   spec.LabelLookback,
		gap:        b.class(spec.GapClass),
		quote:      b.class(spec.QuoteChar),
		digit:      b.class(spec.DigitClass),
		standInMin: spec.StandInMinLength,
		keptMax:    spec.KeptMaxLength,
		status:     toSet(b.spec.rules.StatusWords),
		schemeWord: toSet(spec.SchemeWords),
		schemeKey:  toSet(spec.SchemeKeys),
		open:       b.class(spec.OpenChar),
		close:      b.class(spec.CloseChar),
		blockStart: b.class(spec.BlockChar),
		blockMark:  b.class(spec.MarkChar),
		lineBreak:  b.class(spec.BreakChar),
		indent:     b.class(spec.IndentChar),
	}, b.err
}

var backslashes = rangeSet(backslash, backslash)

// keyBefore finds the key before a separator, extending it only for an exact localized alias.
// An empty span means there is no key or that it is owned by the mnemonic rule; the flag tells whether the
// key stood in quotes.
func (k *keyPairs) keyBefore(units []uint16, at int) (span, bool) {
	end := labelStart(units, at, k.gap, unbounded)
	// A quoted subscript (`config['password'] = ...`): the `]` is not part of the key.
	if end > 1 && units[end-1] == ']' && k.quote.has(units[end-2]) {
		end--
	}
	var quote uint16
	escaped := false
	if end > 0 && k.quote.has(units[end-1]) {
		quote = units[end-1]
		quoteAt := end - 1
		end = labelStart(units, end-1, backslashes, unbounded)
		escaped = end != quoteAt
	}
	start := labelStart(units, end, k.keyChar, k.keyMax)
	keys := k.e.keys
	form := keys.exactKeyForm(units[start:end])
	if keys.mnemonic[form] {
		return span{}, false
	}
	if !escaped && keys.aliasesTails[form] {
		if alias := k.localizedStart(units, span{start, end}, quote); alias >= 0 {
			return span{alias, end}, quote != 0
		}
	}
	if keys.localized[form] {
		return span{}, false
	}
	return span{start, end}, quote != 0
}

func (k *keyPairs) localizedStart(units []uint16, token span, quote uint16) int {
	floor := max(0, token.end-k.keyMax)
	keys := k.e.keys
	if quote != 0 {
		for i := token.end - 1; i >= max(0, floor-1); i-- {
			switch units[i] {
			case quote:
				if keys.localized[keys.exactKeyForm(units[i+1:token.end])] {
					return i + 1
				}
				return -1
			case '\r', '\n', '\u2028', '\u2029':
				return -1
			}
		}
		return -1
	}
	start := -1
	for i := token.start; i >= floor; i-- {
		if i > 0 {
			before := units[i-1]
			if k.keyChar.has(before) || before == '\'' || before == '’' {
				continue
			}
		}
		if keys.localized[keys.exactKeyForm(units[i:token.end])] {
			start = i
		}
	}
	return start
}

// isAuthorizationKey is true when the key, lower-cased without `-` and `_`, is a scheme key.
func (k *keyPairs) isAuthorizationKey(key []uint16) bool {
	var compact []uint16
	for _, unit := range lowerUnits(key) {
		if unit != '-' && unit != '_' {
			compact = append(compact, unit)
		}
	}
	return k.schemeKey[foldString(compact)]
}

func (k *keyPairs) isDigits(value []uint16) bool {
	return runEnd(value, 0, k.digit, unbounded) == len(value)
}

// isKept is true for a value that stays under a key whose verdict says secret: a stand-in, a documentation
// placeholder, a status word, an authorization scheme word under an authorization key, and under a `string`
// verdict a plain number. The caller has checked that the value is not longer than `keptMaxLength`.
func (k *keyPairs) isKept(key []uint16, value []uint16, verdict Verdict) bool {
	isStandIn := len(value) >= k.standInMin && k.e.evidence.isTrivialValue(value)
	if isStandIn || k.e.evidence.isDocPlaceholder(value) {
		return true
	}
	word := foldString(k.e.evidence.trim(value))
	if k.status[word] || (k.schemeWord[word] && k.isAuthorizationKey(key)) {
		return true
	}
	return verdict == VerdictString && k.isDigits(value)
}

// queryValueEnd is `trimQueryValue` (SPEC 5.3) with the next `&` remembered: a text of many pairs inside one
// long run would otherwise read the run at every pair.
func queryValueEnd(units []uint16, ampersands *starts, label int, value span) int {
	if label == 0 || (units[label-1] != '?' && units[label-1] != '&') {
		return value.end
	}
	next := ampersands.next(value.start)
	if next == -1 || next >= value.end {
		return value.end
	}
	return next
}

// isRedacted is true for a value that is not empty, not a placeholder and not kept (SPEC 4.18 step 3); a
// bracketed value is never kept as a stand-in.
func (k *keyPairs) isRedacted(t *text, key span, value span, verdict Verdict, bracketed bool) bool {
	if value.end <= value.start || k.e.placeholders.isValue(t, value.start, value.end) {
		return false
	}
	isShort := value.end-value.start <= k.keptMax
	if bracketed || !isShort {
		return true
	}
	return !k.isKept(t.units[key.start:key.end], t.units[value.start:value.end], verdict)
}

// value is where a value of a key-pairs match starts and ends. restart is where the search goes on, open is
// true for a value that has no end and runs to the end of the text (fail closed), bracketed for `{...}`
// and `[...]`. fallback is the end of the old shape of a widened value (-1 for none): when the widened value
// is kept, the old range is still output.
type value struct {
	span
	restart   int
	open      bool
	bracketed bool
	fallback  int
}

// scanState is what one scan shares between its values: the memoized run end, the next `&`, and covered, the
// end of the last bracketed value or block scalar (one that opens inside it is read as a plain run).
type scanState struct {
	run        func(int) int
	ampersands *starts
	covered    int
}

func (k *keyPairs) openValue(t *text, start int) value {
	return value{span: span{start, t.length()}, restart: t.length(), open: true, fallback: -1}
}

func closedValue(start, end, restart int) value {
	return value{span: span{start, end}, restart: restart, fallback: -1}
}

// bracketEnd is the end (after the matching bracket) of the bracketed value that opens at `at`, or -1: `{ [`
// count up, `} ]` count down, double-quoted strings (with backslash escapes) are skipped; -1 when the bracket
// or a string is not closed before `limit`.
func (k *keyPairs) bracketEnd(units []uint16, at int, limit int) int {
	depth := 0
	inString := false
	for i := at; i < limit; i++ {
		unit := units[i]
		switch {
		case inString:
			if unit == backslash {
				i++
			} else if unit == '"' {
				inString = false
			}
		case unit == '"':
			inString = true
		case k.open.has(unit):
			depth++
		case k.close.has(unit):
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// blockEnd is the end of the YAML block scalar whose header (`|` or `>`, up to two indicator units, spaces)
// starts at `at` and ends the line, for a key that starts at `keyStart`: the end of the last line below the
// key line's indentation that is not blank, or -1 when there is no header or no such line.
func (k *keyPairs) blockEnd(units []uint16, at int, keyStart int) int {
	head := at + 1
	for head-at <= 2 && head < len(units) && k.blockMark.has(units[head]) {
		head++
	}
	head = runEnd(units, head, k.indent, unbounded)
	if head >= len(units) || !k.lineBreak.has(units[head]) {
		return -1
	}
	lineStart := keyStart
	for lineStart > 0 && !k.lineBreak.has(units[lineStart-1]) {
		lineStart--
	}
	keyIndent := runEnd(units, lineStart, k.indent, unbounded) - lineStart
	end := -1
	for line := head + 1; line <= len(units); {
		indentEnd := runEnd(units, line, k.indent, unbounded)
		lineEnd := indentEnd
		for lineEnd < len(units) && !k.lineBreak.has(units[lineEnd]) {
			lineEnd++
		}
		if lineEnd > indentEnd {
			if indentEnd-line <= keyIndent {
				break
			}
			end = lineEnd
		}
		line = lineEnd + 1
	}
	return end
}

// tripleQuoteEnd is the start of the first run of three `quote` units from `from` and before `limit`, or -1.
func tripleQuoteEnd(units []uint16, from int, quote uint16, limit int) int {
	for i := from; i < limit; i++ {
		if units[i] == quote && i+2 < len(units) && units[i+1] == quote && units[i+2] == quote {
			return i
		}
	}
	return -1
}

// readQuoted reads a quoted value; origin is where the label ended. A triple quote, a value read from the
// next line and a doubled quote that the old rule closed earlier let the search go on inside the value, so a
// pair inside it is still found.
func (k *keyPairs) readQuoted(t *text, from int, quote uint16, layers int, origin int) value {
	units := t.units
	limit := min(t.length(), from+k.valueLimit)
	if layers == 0 && from+1 < len(units) && units[from] == quote && units[from+1] == quote {
		close := tripleQuoteEnd(units, from+2, quote, limit)
		if close < 0 {
			return k.openValue(t, from+2)
		}
		return closedValue(from+2, close, origin)
	}
	close := closingQuote(units, from, quote, layers, limit, true)
	if close < 0 {
		return k.openValue(t, from)
	}
	early := closingQuote(units, from, quote, layers, limit, false)
	restart := origin
	if from == origin {
		restart = max(early, from)
	}
	found := closedValue(from, close, restart)
	if from == origin && early != close {
		found.fallback = early
	}
	return found
}

func (k *keyPairs) readBracketed(t *text, from int, keyStart int, st *scanState) value {
	end := k.bracketEnd(t.units, from, min(t.length(), from+k.valueLimit))
	// A bracket that is not closed reaches to the end of its line; the plain run of the same start (the old
	// value) stays inside the range either way.
	if end < 0 {
		end = from
		for end < len(t.units) && !k.lineBreak.has(t.units[end]) {
			end++
		}
	}
	label := labelStart(t.units, keyStart, k.ident, k.lookback)
	stop := max(end, queryValueEnd(t.units, st.ampersands, label, span{from, st.run(from)}))
	st.covered = stop
	found := closedValue(from, stop, from)
	found.bracketed = true
	return found
}

// readValue is the value after the separator of a match: quoted, bracketed, a block scalar or a run.
// The second result is false for an empty run.
func (k *keyPairs) readValue(t *text, loc []int, keyStart int, quoted bool, st *scanState) (value, bool) {
	units := t.units
	separator, from := loc[0], loc[1]
	var quote uint16
	layers := 0
	if loc[4] >= 0 {
		quote = units[loc[4]]
		layers = loc[3] - loc[2]
	}
	isColon := units[separator] == ':' && (separator+1 >= len(units) || units[separator+1] != '=')
	if quote == 0 && quoted && isColon && from < len(units) && k.lineBreak.has(units[from]) {
		// A quoted key, a colon and a line break: the value may start on the next line.
		next := runEnd(units, from, k.gap, unbounded)
		if next < len(units) && k.quote.has(units[next]) {
			quote, layers, from = units[next], 0, next+1
		} else if next < len(units) && k.open.has(units[next]) {
			from = next
		}
	}
	if quote != 0 {
		return k.readQuoted(t, from, quote, layers, loc[1]), true
	}
	if from >= st.covered && from < len(units) && k.open.has(units[from]) {
		return k.readBracketed(t, from, keyStart, st), true
	}
	if from >= st.covered && isColon && from < len(units) && k.blockStart.has(units[from]) {
		if end := k.blockEnd(units, from, keyStart); end >= 0 {
			st.covered = end
			return closedValue(from, end, from), true
		}
	}
	stop := st.run(from)
	if stop == from {
		return value{}, false
	}
	label := labelStart(units, keyStart, k.ident, k.lookback)
	return closedValue(from, queryValueEnd(units, st.ampersands, label, span{from, stop}), from), true
}

func (k *keyPairs) scan(t *text) []span {
	var found []span
	var memo runMemo
	ampersands := newStarts(t, []string{"&"})
	measure := func(from int) int { return guardedRunEnd(t.units, from, k.run, unbounded) }
	run := func(from int) int { return memo.remember(from, measure) }
	st := &scanState{run: run, ampersands: ampersands}
	for from := 0; ; {
		loc := k.search.find(t, from)
		if loc == nil {
			return found
		}
		matchStart, valueStart := loc[0], loc[1]
		from = valueStart
		key, isQuotedKey := k.keyBefore(t.units, matchStart)
		if key.start == key.end {
			continue
		}
		verdict := k.e.keys.keyVerdict(t.units[key.start:key.end])
		if verdict == VerdictNone {
			continue
		}
		val, ok := k.readValue(t, loc, key.start, isQuotedKey, st)
		if !ok {
			from = matchStart + 1
			continue
		}
		if val.open {
			return k.failClosed(t, val.start, found)
		}
		// A widened value never vetoes what the old shape of the value hid.
		kept := val.span
		if !k.isRedacted(t, key, kept, verdict, val.bracketed) && val.fallback >= 0 {
			kept.end = val.fallback
		}
		if !k.isRedacted(t, key, kept, verdict, val.bracketed) {
			continue
		}
		found = append(found, kept)
		from = max(val.restart, from)
	}
}

// failClosed is the end of the scan at a value with no closing quote or bracket: the rest of the text is the
// value, unless it is empty or already a placeholder.
func (k *keyPairs) failClosed(t *text, valueStart int, found []span) []span {
	if valueStart < t.length() && !k.e.placeholders.isValue(t, valueStart, t.length()) {
		found = append(found, span{valueStart, t.length()})
	}
	return found
}
