package redaction

import (
	"encoding/json"
	"errors"
	"sort"
)

// scanner runs one rule kind over a text and returns its ranges in the order of its kind.
type scanner interface {
	scan(t *text) []span
}

type pipelineEntry struct {
	id      string
	scanner scanner
	weak    bool
}

type piiEntry struct {
	pipelineEntry
	iban *ibanRule
}

// engine is the interpreter: the loaded spec, compiled once at start-up.
type engine struct {
	spec         *loadedSpec
	placeholders *placeholders
	evidence     *evidence
	keys         *keyNames
	mnemonic     *mnemonicRule
	// pipeline is the rule list of compat and strict that of strict (SPEC 4.10). PII hits are collected separately.
	pipeline   []pipelineEntry
	strict     []pipelineEntry
	pii        []piiEntry
	full       []pipelineEntry
	letters    *letterTable
	whitespace *unitSet
	skipKeys   [][]uint16
	failureIDs map[string]bool
}

// builder compiles spec text; the first failure sticks and every later call is a no-op.
type builder struct {
	spec *loadedSpec
	err  error
}

func (b *builder) fail(err error) {
	if b.err == nil {
		b.err = err
	}
}

func (b *builder) pattern(template string) string {
	if b.err != nil {
		return ""
	}
	expanded, err := b.spec.expand(template)
	b.fail(err)
	return expanded
}

func (b *builder) class(template string) *unitSet {
	set, err := parseClass(b.pattern(template))
	b.fail(err)
	return set
}

func (b *builder) searcher(template string) *searcher {
	found, err := newSearcher(b.pattern(template))
	b.fail(err)
	return found
}

func (b *builder) anchored(template string) *anchored {
	found, err := newAnchored(b.pattern(template), "")
	b.fail(err)
	return found
}

// unit is the one UTF-16 unit of spec text that must be exactly one unit (a separator, a dash, a mask
// character); anything else is a malformed spec.
func (b *builder) unit(text string) uint16 {
	units := decodeUTF8(text)
	if len(units) != 1 {
		b.fail(errSpecRejected)
		return 0
	}
	return units[0]
}

func (b *builder) classes(templates []string) []*unitSet {
	sets := make([]*unitSet, len(templates))
	for i, template := range templates {
		sets[i] = b.class(template)
	}
	return sets
}

func decodeRule(raw json.RawMessage, into any) error {
	if err := json.Unmarshal(raw, into); err != nil {
		return errSpecRejected
	}
	return nil
}

func newEngine(spec *loadedSpec) (*engine, error) {
	b := &builder{spec: spec}
	grammar := b.pattern(spec.rules.Patterns.Placeholder)
	if b.err != nil {
		return nil, b.err
	}
	found, err := newPlaceholders(spec, grammar)
	if err != nil {
		return nil, err
	}
	ids := spec.algorithms.RuleIDs
	failures := []string{ids.SizeLimit, ids.DepthLimit, ids.Circular, ids.Failed, ids.Error}
	e := &engine{spec: spec, placeholders: found, failureIDs: toSet(failures)}
	e.whitespace = b.class("[{{WS}}]")
	e.evidence = newEvidence(b, found, e.whitespace)
	e.keys = newKeyNames(&spec.keys, found)
	for _, key := range spec.keys.StructuralSkipKeys {
		e.skipKeys = append(e.skipKeys, decodeUTF8(key))
	}
	if e.letters, err = parseLetters(spec.algorithms.Letters.Ranges); err != nil {
		return nil, err
	}
	if err = e.buildModeRules(b); err != nil {
		return nil, err
	}
	if e.full, err = e.buildRules(b, spec.rules.Full, e.fullKinds()); err != nil {
		return nil, err
	}
	if b.err != nil {
		return nil, b.err
	}
	return e, nil
}

func asUnitLists(words []string) [][]uint16 {
	lists := make([][]uint16, len(words))
	for i, word := range words {
		lists[i] = decodeUTF8(word)
	}
	return lists
}

func newEvidence(b *builder, found *placeholders, whitespace *unitSet) *evidence {
	algorithms := &b.spec.algorithms
	trivial := algorithms.Trivial
	v := &evidence{
		quotes:       decodeUTF8(algorithms.Evidence.QuoteChars),
		classes:      b.classes(algorithms.Evidence.Classes),
		minClasses:   algorithms.Evidence.MinClasses,
		threshold:    algorithms.Evidence.EntropyThreshold,
		trivialWords: toSet(trivial.Words),
		wrapperInner: b.class(trivial.WrapperInner),
		docPrefixes:  asUnitLists(algorithms.DocPlaceholder.Prefixes),
		docSuffixes:  asUnitLists(algorithms.DocPlaceholder.Suffixes),
		docSeparator: b.class(algorithms.DocPlaceholder.Separator),
		whitespace:   whitespace,
		placeholders: found,
	}
	for _, mask := range trivial.MaskChars {
		v.maskChars = append(v.maskChars, b.unit(mask))
	}
	for _, pair := range trivial.Wrappers {
		if len(pair) != 2 {
			b.fail(errSpecRejected)
			continue
		}
		v.wrappers = append(v.wrappers, [2]uint16{b.unit(pair[0]), b.unit(pair[1])})
	}
	return v
}

type ruleHead struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Weak bool   `json:"weak"`
}

type ruleBuilder func(*builder, json.RawMessage) (scanner, error)

// standardKinds are the rule kinds of the standard tier (`pipeline`); anything else in it stops the
// package at load time.
func (e *engine) standardKinds() map[string]ruleBuilder {
	return map[string]ruleBuilder{
		"regex":          e.newRegexRule,
		"dotted-token":   e.newDottedToken,
		"pem-blocks":     e.newPemBlocks,
		"cookie-lines":   e.newCookieLines,
		"auth-values":    e.newAuthValues,
		"keyword-pairs":  e.newKeywordPairs,
		"quoted-pairs":   e.newQuotedPairs,
		"unquoted-pairs": e.newUnquotedPairs,
		"key-pairs":      e.newKeyPairs,
		"query-values":   e.newQueryValues,
	}
}

// fullKinds are the rule kinds of the full tier (`full`).
func (e *engine) fullKinds() map[string]ruleBuilder {
	return map[string]ruleBuilder{
		"regex":          e.newRegexRule,
		"token":          e.newTokenRule,
		"dash-chain":     e.newDashChain,
		"sendgrid-key":   e.newSendgridKey,
		"pem-key":        e.newPemKey,
		"credential-uri": e.newCredentialURI,
	}
}

// buildModeRules builds the two standard modes, their shared mnemonic rule, and PII.
func (e *engine) buildModeRules(b *builder) error {
	rules := &e.spec.rules
	var standard []json.RawMessage
	for _, raw := range rules.Pipeline {
		var head ruleHead
		if err := decodeRule(raw, &head); err != nil {
			return err
		}
		if head.Kind != "mnemonic" {
			standard = append(standard, raw)
			continue
		}
		if e.mnemonic != nil {
			return errSpecRejected
		}
		var err error
		if e.mnemonic, err = e.newMnemonic(b, raw); err != nil {
			return err
		}
	}
	if e.mnemonic == nil {
		return errSpecRejected
	}
	kinds := e.standardKinds()
	var err error
	if e.pipeline, err = e.buildRules(b, standard, kinds); err != nil {
		return err
	}
	raws, err := strictRules(standard, rules.Strict)
	if err != nil {
		return err
	}
	if e.strict, err = e.buildRules(b, raws, kinds); err != nil {
		return err
	}
	for _, raw := range rules.PII {
		var head ruleHead
		if err := decodeRule(raw, &head); err != nil {
			return err
		}
		entry := piiEntry{pipelineEntry: pipelineEntry{id: head.ID}}
		switch head.Kind {
		case "iban":
			entry.iban, err = e.newIBAN(b, raw)
		case "regex":
			entry.scanner, err = e.newRegexRule(b, raw)
		default:
			return errSpecRejected
		}
		if err != nil {
			return err
		}
		e.pii = append(e.pii, entry)
	}
	return nil
}

func (e *engine) buildRules(
	b *builder, raws []json.RawMessage, kinds map[string]ruleBuilder,
) ([]pipelineEntry, error) {
	rules := make([]pipelineEntry, 0, len(raws))
	for _, raw := range raws {
		var head ruleHead
		if err := decodeRule(raw, &head); err != nil {
			return nil, err
		}
		build, known := kinds[head.Kind]
		if !known {
			return nil, errors.New("redaction: unknown rule kind in the spec")
		}
		rule, err := build(b, raw)
		if err != nil {
			return nil, err
		}
		rules = append(rules, pipelineEntry{id: head.ID, scanner: rule, weak: head.Weak})
	}
	return rules, nil
}

// detectOpts is what decides the rule list of a scan: the mode and the opt-in `pii` group (SPEC 4).
type detectOpts struct {
	strict bool
	pii    bool
}

// scanFloor is the shortest text (or object key) a scan looks at: none in strict or with `pii`, else
// `text.minScanLength` (SPEC 4, 9.1).
func (e *engine) scanFloor(opts detectOpts) int {
	if opts.strict || opts.pii {
		return 0
	}
	return e.spec.algorithms.Text.MinScanLength
}

// detect is the standard tier on a whole text: every rule of the list in order, hits merged.
func (e *engine) detect(t *text, opts detectOpts, full ...hit) []hit {
	return mergeHits(e.detectRaw(t, opts, full...))
}

// detectRaw is `detect` before the merge: one hit per rule match, in rule order. A whole JSON text
// widens each of them on its own (SPEC 9.1), so a merged span cannot hide a hit it absorbed.
func (e *engine) detectRaw(t *text, opts detectOpts, full ...hit) []hit {
	if t.length() < e.scanFloor(opts) {
		return nil
	}
	entries := e.pipeline
	if opts.strict {
		entries = e.strict
	}
	found, strong := collectSplit(entries, t)
	hits := append(full, found...)
	piiStart := len(hits)
	if opts.pii {
		whole := []span{{0, t.length()}}
		segments := whole
		for _, entry := range e.pii {
			if entry.iban != nil {
				var cursor int
				segments = nil
				for _, found := range entry.iban.scan(t) {
					if cursor < found.start {
						segments = append(segments, span{cursor, found.start})
					}
					hits = append(hits, hit{id: entry.id, start: found.start, end: found.end})
					cursor = max(cursor, found.end)
				}
				if cursor < t.length() {
					segments = append(segments, span{cursor, t.length()})
				}
				continue
			}
			numeric := entry.id == "phone" || entry.id == "card"
			parts := whole
			if numeric {
				parts = segments
			}
			for _, part := range parts {
				view := t
				if part != whole[0] {
					view = newText(t.units[part.start:part.end])
				}
				for _, found := range entry.scanner.scan(view) {
					found.start += part.start
					found.end += part.start
					hits = append(hits, hit{id: entry.id, start: found.start, end: found.end})
				}
			}
		}
	}
	boundary := append(append(append([]hit(nil), full...), strong...), hits[piiStart:]...)
	if spans := e.mnemonic.scan(t, mergeHits(boundary)); len(spans) != 0 {
		mnemonicHits := make([]hit, 0, len(spans)+len(hits)-piiStart)
		for _, s := range spans {
			mnemonicHits = append(mnemonicHits, hit{id: e.mnemonic.id, start: s.start, end: s.end})
		}
		hits = append(hits[:piiStart], append(mnemonicHits, hits[piiStart:]...)...)
	}
	return hits
}

// collectHits runs every rule of the list over the text, in order, and tags each span with its rule.
func collectHits(entries []pipelineEntry, t *text) []hit {
	hits, _ := collectSplit(entries, t)
	return hits
}

// collectSplit is collectHits and, besides, the hits of the rules that are not `weak` (SPEC 4.25): the
// mnemonic stage takes only those as boundaries.
func collectSplit(entries []pipelineEntry, t *text) (all []hit, strong []hit) {
	for _, entry := range entries {
		for _, found := range entry.scanner.scan(t) {
			next := hit{id: entry.id, start: found.start, end: found.end}
			all = append(all, next)
			if !entry.weak {
				strong = append(strong, next)
			}
		}
	}
	return all, strong
}

// mergeHits sorts by start (stable: equal starts keep pipeline order) and folds overlapping or
// touching hits into the earliest one (SPEC 7).
func mergeHits(hits []hit) []hit {
	sorted := append([]hit(nil), hits...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].start < sorted[j].start })
	merged := make([]hit, 0, len(sorted))
	for _, next := range sorted {
		last := len(merged) - 1
		if last >= 0 && next.start <= merged[last].end {
			merged[last].end = max(merged[last].end, next.end)
			continue
		}
		merged = append(merged, next)
	}
	return merged
}

// splice replaces every hit (already merged) by its read placeholder.
func (e *engine) splice(units []uint16, hits []hit) []uint16 {
	out := make([]uint16, 0, len(units))
	cursor := 0
	for _, found := range hits {
		out = append(out, units[cursor:found.start]...)
		out = append(out, e.placeholders.readUnits(found.id)...)
		cursor = found.end
	}
	return append(out, units[cursor:]...)
}
