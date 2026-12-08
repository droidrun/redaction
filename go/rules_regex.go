package redaction

import (
	"encoding/json"
)

// filters are the post-filters of SPEC 4.1 step 3: a candidate that fails one is dropped.
type filters struct {
	requireClass    *unitSet
	requireLiteral  []uint16
	dropPlaceholder bool
	ignoreEquals    [][]uint16
	statusWords     map[string]bool
	ignoreSuffixes  [][]uint16
	ignoreWords     map[string]bool
	ignoreLabels    []string
	wordGap         *unitSet
	ignoreBefore    *unitSet
	ignoreAfter     *unitSet
	numericEdges    string
	ignoreDate      bool
	check           func(value []uint16) bool
	trim            *trimGroups
	placeholders    *placeholders
}

// trimGroups is SPEC 4.1 `trimGroups`: a candidate that fails its check is cut down at group separators.
type trimGroups struct {
	separator *unitSet
	lead      *unitSet
	minDigits int
	maxDigits int
}

type trims struct {
	SeparatorClass string `json:"separatorClass"`
	LeadClass      string `json:"leadClass"`
	MinDigits      int    `json:"minDigits"`
	MaxDigits      int    `json:"maxDigits"`
}

// filterSpec holds the filter fields of a rule.
type filterSpec struct {
	RequireClass      string   `json:"requireClass"`
	RequireLiteral    string   `json:"requireLiteral"`
	DropPlaceholder   bool     `json:"dropPlaceholder"`
	IgnoreEquals      []string `json:"ignoreEquals"`
	IgnoreStatusWords bool     `json:"ignoreStatusWords"`
	IgnoreSuffixes    []string `json:"ignoreSuffixes"`
	IgnoreAfterWords  []string `json:"ignoreAfterWords"`
	IgnoreAfterLabels []string `json:"ignoreAfterLabels"`
	AfterGapClass     string   `json:"afterGapClass"`
	IgnoreBeforeClass string   `json:"ignoreBeforeClass"`
	IgnoreAfterClass  string   `json:"ignoreAfterClass"`
	Check             string   `json:"check"`
	MinColons         int      `json:"minColons"`
	NumericEdges      string   `json:"numericEdges"`
	IgnoreDate        bool     `json:"ignoreDate"`
	TrimGroups        *trims   `json:"trimGroups"`
}

// optionalClass is the class of a field that may be absent: nil when it is.
func (b *builder) optionalClass(template string) *unitSet {
	if template == "" {
		return nil
	}
	return b.class(template)
}

// namedCheck is the check of a `regex` rule (SPEC 5.8–5.9); unknown names stop the package at load time.
func (b *builder) namedCheck(spec filterSpec) func(value []uint16) bool {
	switch spec.Check {
	case "":
		return nil
	case "ipv6":
		return func(value []uint16) bool { return isIpv6(unitsToString(value), spec.MinColons) }
	case "ipv6-zone":
		return func(value []uint16) bool {
			for i, unit := range value {
				if unit == '%' {
					return isIpv6(unitsToString(value[:i]), spec.MinColons)
				}
			}
			return false
		}
	case "otp-alphanumeric":
		return func(value []uint16) bool {
			letters, digits := 0, 0
			letterAfterDigit := false
			for _, unit := range value {
				switch {
				case unit >= 'A' && unit <= 'Z':
					letters++
					letterAfterDigit = letterAfterDigit || digits > 0
				case digitSet.has(unit):
					digits++
				}
			}
			return letters >= 2 && digits >= 2 && letterAfterDigit
		}
	case "luhn":
		return luhn
	case "mac":
		return macAddress
	}
	b.fail(errSpecRejected)
	return nil
}

func (e *engine) newFilters(b *builder, spec filterSpec) filters {
	if spec.NumericEdges != "" && spec.NumericEdges != "run" && spec.NumericEdges != "code" {
		b.fail(errSpecRejected)
	}
	found := filters{
		requireLiteral:  decodeUTF8(spec.RequireLiteral),
		dropPlaceholder: spec.DropPlaceholder,
		ignoreEquals:    asUnitLists(spec.IgnoreEquals),
		ignoreSuffixes:  asUnitLists(spec.IgnoreSuffixes),
		ignoreWords:     toSet(spec.IgnoreAfterWords),
		ignoreLabels:    spec.IgnoreAfterLabels,
		wordGap:         b.optionalClass(spec.AfterGapClass),
		ignoreBefore:    b.optionalClass(spec.IgnoreBeforeClass),
		ignoreAfter:     b.optionalClass(spec.IgnoreAfterClass),
		numericEdges:    spec.NumericEdges,
		ignoreDate:      spec.IgnoreDate,
		check:           b.namedCheck(spec),
		placeholders:    e.placeholders,
	}
	found.requireClass = b.optionalClass(spec.RequireClass)
	if spec.TrimGroups != nil {
		found.trim = &trimGroups{
			separator: b.class(spec.TrimGroups.SeparatorClass),
			lead:      b.class(spec.TrimGroups.LeadClass),
			minDigits: spec.TrimGroups.MinDigits,
			maxDigits: spec.TrimGroups.MaxDigits,
		}
	}
	if spec.IgnoreStatusWords {
		found.statusWords = toSet(b.spec.rules.StatusWords)
	}
	return found
}

// endsWithSuffix is true when the lower-cased value ends with one of the listed literals.
func (f *filters) endsWithSuffix(value []uint16) bool {
	lowered := lowerUnits(value)
	for _, suffix := range f.ignoreSuffixes {
		if hasUnitsAt(lowered, suffix, len(lowered)-len(suffix)) {
			return true
		}
	}
	return false
}

// isAfterIgnoredWord is true when the word before the whole match is one of the listed words (SPEC 4.1).
func (f *filters) isAfterIgnoredWord(units []uint16, match span) bool {
	if len(f.ignoreWords) > 0 && f.ignoreWords[wordBefore(units, match.start, f.wordGap)] {
		return true
	}
	if len(f.ignoreLabels) == 0 {
		return false
	}
	end := match.start
	for end > 0 && match.start-end < 64 {
		switch units[end-1] {
		case ' ', '\t', ':', '=', '#':
			end--
			continue
		}
		break
	}
	for _, label := range f.ignoreLabels {
		start := end - len(label)
		if start >= 0 && (start == 0 || units[start-1] > 127 || !isWordByte(byte(units[start-1]))) && foldString(units[start:end]) == label {
			return true
		}
	}
	return false
}

// isPieceOfMore is true when the unit before the whole match is in `ignoreBeforeClass` or the unit after
// it is in `ignoreAfterClass`: the match is a part of something longer.
func (f *filters) isPieceOfMore(units []uint16, match span) bool {
	if f.ignoreBefore != nil && match.start > 0 && f.ignoreBefore.has(units[match.start-1]) {
		return true
	}
	return f.ignoreAfter != nil && match.end < len(units) && f.ignoreAfter.has(units[match.end])
}

// trimmed is the longest part of a failed candidate, cut at group separators, that has a lead, enough
// digits and passes the check (SPEC 4.1 `trimGroups`): the digits in descending order, then the leftmost.
func (f *filters) trimmed(units []uint16, candidate span) (span, bool) {
	starts := []int{candidate.start}
	var ends []int
	digitsBefore := []int{0}
	for at := candidate.start; at < candidate.end; at++ {
		if f.trim.separator.has(units[at]) {
			digitsBefore = append(digitsBefore, digitsBefore[len(digitsBefore)-1])
			ends = append(ends, at)
			starts = append(starts, at+1)
			continue
		}
		digitsBefore = append(digitsBefore, digitsBefore[len(digitsBefore)-1]+1)
	}
	ends = append(ends, candidate.end)
	var best span
	bestDigits := 0
	for _, from := range starts {
		for _, to := range ends {
			if to <= from || (from == candidate.start && to == candidate.end) {
				continue
			}
			digits := digitsBefore[to-candidate.start] - digitsBefore[from-candidate.start]
			if digits < f.trim.minDigits || digits > f.trim.maxDigits || digits <= bestDigits {
				continue
			}
			if f.trim.lead.has(units[from]) && f.check(units[from:to]) {
				best = span{from, to}
				bestDigits = digits
			}
		}
	}
	return best, bestDigits > 0
}

// passes says whether the candidate survives the filters; `match` is the whole match it came from.
func (f *filters) passes(t *text, candidate span, match span) bool {
	return f.admits(t, candidate, match, true)
}

// admits is passes, with the check optional: a candidate that fails only its check may be trimmed.
func (f *filters) admits(t *text, candidate span, match span, withCheck bool) bool {
	value := t.units[candidate.start:candidate.end]
	if f.requireClass != nil && !f.requireClass.hasAnyIn(value) {
		return false
	}
	if len(f.requireLiteral) > 0 && !containsUnits(value, f.requireLiteral) {
		return false
	}
	for _, ignored := range f.ignoreEquals {
		if equalUnits(value, ignored) {
			return false
		}
	}
	if len(f.statusWords) > 0 && f.statusWords[foldString(value)] {
		return false
	}
	if f.endsWithSuffix(value) {
		return false
	}
	if f.isAfterIgnoredWord(t.units, match) || f.isPieceOfMore(t.units, match) {
		return false
	}
	if f.numericEdges != "" && numericFragment(t.units, candidate, f.numericEdges) {
		return false
	}
	if f.ignoreDate && calendarDate(value, t.units[candidate.end:]) {
		return false
	}
	if withCheck && f.check != nil && !f.check(value) {
		return false
	}
	return !f.dropPlaceholder || !f.placeholders.isValue(t, candidate.start, candidate.end)
}

type regexSpec struct {
	filterSpec
	Pattern   string `json:"pattern"`
	Group     int    `json:"group"`
	NotBefore string `json:"notBefore"`
	NotAfter  string `json:"notAfter"`
}

// regexRule is SPEC 4.1: one portable pattern, optional neighbour guards and filters.
type regexRule struct {
	search    *searcher
	group     int
	notBefore *unitSet
	notAfter  *unitSet
	filters   filters
}

func (e *engine) newRegexRule(b *builder, raw json.RawMessage) (scanner, error) {
	var spec regexSpec
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	rule := &regexRule{
		search:  b.searcher(spec.Pattern),
		group:   spec.Group,
		filters: e.newFilters(b, spec.filterSpec),
	}
	if b.err == nil && spec.Check == "ipv6-zone" {
		// The check itself requires %. Skip colon-heavy inputs that have no zone delimiter.
		rule.search.needs = []string{"%"}
	}
	if spec.NotBefore != "" {
		rule.notBefore = b.class(spec.NotBefore)
	}
	if spec.NotAfter != "" {
		rule.notAfter = b.class(spec.NotAfter)
	}
	return rule, b.err
}

// refuses is true when a unit next to the match is in a guard class.
func (r *regexRule) refuses(units []uint16, match span) bool {
	if r.notBefore != nil && match.start > 0 && r.notBefore.has(units[match.start-1]) {
		return true
	}
	return r.notAfter != nil && match.end < len(units) && r.notAfter.has(units[match.end])
}

func (r *regexRule) candidate(loc []int) (span, bool) {
	if r.group == 0 {
		return span{loc[0], loc[1]}, true
	}
	start, end := loc[2*r.group], loc[2*r.group+1]
	return span{start, end}, start >= 0
}

func (r *regexRule) scan(t *text) []span {
	var found []span
	for from := 0; ; {
		loc := r.search.find(t, from)
		if loc == nil {
			return found
		}
		match := span{loc[0], loc[1]}
		if r.refuses(t.units, match) {
			from = match.start + 1
			continue
		}
		from = max(match.end, match.start+1)
		candidate, taken := r.candidate(loc)
		switch {
		case !taken:
		case r.filters.passes(t, candidate, match):
			found = append(found, candidate)
		case r.filters.trim != nil && r.filters.admits(t, candidate, match, false):
			if part, ok := r.filters.trimmed(t.units, candidate); ok {
				found = append(found, part)
			}
		}
	}
}

type dottedSpec struct {
	Lead         string `json:"lead"`
	Separator    string `json:"separator"`
	SegmentClass string `json:"segmentClass"`
	WordClass    string `json:"wordClass"`
	MinSegment   int    `json:"minSegment"`
	Segments     int    `json:"segments"`
}

// dottedToken is SPEC 4.2: the JSON Web Token shape, in linear time.
type dottedToken struct {
	lead       []uint16
	separator  uint16
	segment    *unitSet
	word       *unitSet
	minSegment int
	segments   int
}

func (e *engine) newDottedToken(b *builder, raw json.RawMessage) (scanner, error) {
	var spec dottedSpec
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	return &dottedToken{
		lead:       decodeUTF8(spec.Lead),
		separator:  b.unit(spec.Separator),
		segment:    b.class(spec.SegmentClass),
		word:       b.class(spec.WordClass),
		minSegment: spec.MinSegment,
		segments:   spec.Segments,
	}, b.err
}

func (d *dottedToken) isWordAt(units []uint16, at int) bool {
	return at >= 0 && at < len(units) && d.word.has(units[at])
}

func (d *dottedToken) isBoundary(units []uint16, at int) bool {
	return d.isWordAt(units, at-1) != d.isWordAt(units, at)
}

// lastSegmentEnd is the end of the longest last segment that ends on a word boundary, or -1.
func (d *dottedToken) lastSegmentEnd(units []uint16, from int, length int) int {
	for take := length; take >= d.minSegment; take-- {
		if d.isBoundary(units, from+take) {
			return from + take
		}
	}
	return -1
}

// match tries one start. It returns the match end, or -1 and the end of the first segment's run.
func (d *dottedToken) match(units []uint16, start int) (int, int) {
	position := start + len(d.lead)
	firstRunEnd := position
	for segment := 0; segment < d.segments; segment++ {
		end := runEnd(units, position, d.segment, unbounded)
		if segment == 0 {
			firstRunEnd = end
		}
		length := end - position
		if length < d.minSegment {
			return -1, firstRunEnd
		}
		if segment == d.segments-1 {
			return d.lastSegmentEnd(units, position, length), firstRunEnd
		}
		if end >= len(units) || units[end] != d.separator {
			return -1, firstRunEnd
		}
		position = end + 1
	}
	return -1, firstRunEnd
}

func (d *dottedToken) scan(t *text) []span {
	var found []span
	from := 0
	skipUntil := 0
	for {
		start := indexUnits(t.units, d.lead, from)
		if start < 0 {
			return found
		}
		from = start + 1
		if start < skipUntil || !d.isBoundary(t.units, start) {
			continue
		}
		end, firstRunEnd := d.match(t.units, start)
		if end < 0 {
			skipUntil = firstRunEnd
			continue
		}
		found = append(found, span{start, end})
		from = end
	}
}

type pemSpec struct {
	Header       string `json:"header"`
	Footer       string `json:"footer"`
	FooterMarker string `json:"footerMarker"`
	BodyChar     string `json:"bodyChar"`
	BodyLimit    int    `json:"bodyLimit"`
}

// pemBlocks is SPEC 4.3: a header through its footer, or through its body-looking run.
type pemBlocks struct {
	header    *searcher
	footer    *anchored
	marker    string
	body      *unitSet
	bodyLimit int
}

func (e *engine) newPemBlocks(b *builder, raw json.RawMessage) (scanner, error) {
	var spec pemSpec
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	return &pemBlocks{
		header:    b.searcher(spec.Header),
		footer:    b.anchored(spec.Footer),
		marker:    textFromString(spec.FooterMarker).mapped,
		body:      b.class(spec.BodyChar),
		bodyLimit: spec.BodyLimit,
	}, b.err
}

func (p *pemBlocks) scan(t *text) []span {
	var found []span
	markers := newStarts(t, []string{p.marker})
	covered := 0
	for from := 0; ; {
		loc := p.header.find(t, from)
		if loc == nil {
			return found
		}
		from = loc[1]
		if loc[0] < covered {
			continue
		}
		bodyEnd := runEnd(t.units, loc[1], p.body, min(p.bodyLimit, len(t.units)-loc[1]))
		covered = bodyEnd
		marker := markers.next(loc[1])
		if marker >= 0 && marker < bodyEnd {
			if end := p.footer.end(t, marker); end >= 0 {
				covered = end
			}
		}
		found = append(found, span{loc[0], covered})
	}
}

type cookieSpec struct {
	filterSpec
	Prefix     string `json:"prefix"`
	PlainChar  string `json:"plainChar"`
	EscapeStop string `json:"escapeStop"`
}

// cookieLines is SPEC 4.4: `Cookie: a=b; c=d` up to the end of the line.
type cookieLines struct {
	search  *searcher
	run     runClasses
	filters filters
}

func (e *engine) newCookieLines(b *builder, raw json.RawMessage) (scanner, error) {
	var spec cookieSpec
	if err := decodeRule(raw, &spec); err != nil {
		return nil, err
	}
	return &cookieLines{
		search:  b.searcher(spec.Prefix),
		run:     runClasses{plain: b.class(spec.PlainChar), stop: b.class(spec.EscapeStop)},
		filters: e.newFilters(b, spec.filterSpec),
	}, b.err
}

func (c *cookieLines) scan(t *text) []span {
	var found []span
	for from := 0; ; {
		loc := c.search.find(t, from)
		if loc == nil {
			return found
		}
		value := span{loc[1], guardedRunEnd(t.units, loc[1], c.run, unbounded)}
		if value.end == value.start {
			from = loc[0] + 1
			continue
		}
		from = value.end
		if c.filters.passes(t, value, span{loc[0], value.end}) {
			found = append(found, value)
		}
	}
}
