package redaction

import (
	"encoding/json"
	"strings"
	"testing"
)

var testMnemonicWords = []string{"pipe", "ability", "frown"}
var testMnemonicSeparators = []string{" ", "\t", ", ", ",, ; ", "; "}
var testMnemonicFields = []string{` hour: ok`, `,, "hour maid": "keep"`, `; "hour-of-day" := ok`}

func TestMnemonicListsKeepFollowingFields(t *testing.T) {
	wrappers := [][2]string{{"", ""}, {"'", "'"}, {`"`, `"`}, {"[", "]"}, {`["`, `"]`}}
	for _, mode := range []Mode{Compat, Strict} {
		for _, gap := range testMnemonicSeparators {
			for _, first := range wrappers {
				for _, second := range wrappers {
					for _, third := range wrappers {
						var list [3]string
						for i, wrap := range [][2]string{first, second, third} {
							list[i] = wrap[0] + testMnemonicWords[i] + wrap[1]
						}
						value := strings.Join(list[:], gap)
						for _, field := range testMnemonicFields {
							input := "seed: " + value + field
							got, _ := RedactText(input, Options{Mode: mode})
							if !strings.HasSuffix(got, field) {
								t.Fatalf("redact %q = %q; missing field %q", input, got, field)
							}
							for _, word := range testMnemonicWords {
								if strings.Contains(got, word) {
									t.Fatalf("redact %q = %q; exposed %q", input, got, word)
								}
							}
						}
					}
				}
			}
		}
	}
}

func TestMnemonicInJSONArrayItemsKeepsFollowingValues(t *testing.T) {
	const suffix = `, true, "keep"]`
	for _, mode := range []Mode{Compat, Strict} {
		for _, value := range []string{"pipe, hour, maid", "pipe, hour, maid ", "'pipe', 'hour', 'maid' "} {
			input := "[" + mnemonicTestJSON(t, "mnemonic: "+value) + suffix
			got, _ := RedactText(input, Options{Mode: mode})
			var decoded []any
			if err := json.Unmarshal([]byte(got), &decoded); err != nil || len(decoded) != 3 || decoded[1] != true || decoded[2] != "keep" || !strings.HasSuffix(got, suffix) {
				t.Fatalf("redact %q = %q; lost JSON or following values", input, got)
			}
			masked, ok := decoded[0].(string)
			if !ok || strings.Contains(masked, "pipe") || strings.Contains(masked, "hour") || strings.Contains(masked, "maid") {
				t.Fatalf("redact %q = %q; mnemonic words not masked", input, got)
			}
		}
	}
}

func TestMnemonicRevision4a(t *testing.T) {
	const m = "[REDACTED:mnemonic]"
	cases := []struct{ name, input, want string }{
		{"quoted group", `seed: ["alpha", "true, doctor, maid"]`, `seed: ["` + m + `", "` + m + `"]`},
		{"escaped quotes", `mnemonic: [\"alpha\", \"true\", \"doctor\", \"maid\"]`, `mnemonic: [\"` + m + `\", \"` + m + `\", \"` + m + `\", \"` + m + `\"]`},
		{"prefixed wrap", `mnemonic: ", [alpha, doctor, maid]"`, `mnemonic: "` + m + `"`},
		{"prefixed literal", `mnemonic: ", true, doctor, maid"`, `mnemonic: "` + m + `"`},
		{"empty before sibling key", `{"note":"about mnemonic:","status":"keep"}`, `{"note":"about mnemonic:","status":"keep"}`},
		{"escaped quote key", `mnemonic: alpha, \"hour\": 1`, `mnemonic: ` + m + `, \"hour\": 1`},
		{"JSON key with escaped quote", `{"mnemonic":["alpha","doctor","maid"],"hour\", price":3}`, `{"mnemonic":["` + m + `","` + m + `","` + m + `"],"hour\", price":3}`},
		{"JSON key with line separator", "{\"mnemonic\":[\"alpha\",\"doctor\",\"maid\"],\"hour\u2028price\":3}", "{\"mnemonic\":[\"" + m + "\",\"" + m + "\",\"" + m + "\"],\"hour\u2028price\":3}"},
		{"bare literal", `["before mnemonic: alpha ", true, ", "]`, `["before mnemonic: ` + m + ` ", true, ", "]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{Compat, Strict} {
				if got, _ := RedactText(tc.input, Options{Mode: mode}); got != tc.want {
					t.Errorf("mode %v: got %q; want %q", mode, got, tc.want)
				}
			}
		})
	}
}

func TestMnemonicStopsOnlyAtBareJSONBooleans(t *testing.T) {
	const m = "[REDACTED:mnemonic]"
	for _, tc := range []struct{ input, want string }{
		{`{"seed":[" true hour maid "]}`, `{"seed":[" ` + m + ` "]}`},
		{`{"mnemonic": ["pipe", true]}`, `{"mnemonic": ["` + m + `", true]}`},
		{`{"mnemonic":[true,"pipe"]}`, `{"mnemonic":[true,"pipe"]}`},
		{`["before mnemonic: pipe ", true, "keep"]`, `["before mnemonic: ` + m + ` ", true, "keep"]`},
		{`seed: pipe hour true maid`, `seed: ` + m},
		{`seed: [false, hour, maid]`, `seed: [` + m + `]`},
	} {
		for _, mode := range []Mode{Compat, Strict} {
			got, _ := RedactText(tc.input, Options{Mode: mode})
			if got != tc.want || (json.Valid([]byte(tc.input)) && !json.Valid([]byte(got))) {
				t.Errorf("mode %v, input %q: got %q; want %q", mode, tc.input, got, tc.want)
			}
		}
	}
}

func TestMnemonicAndSpliceShareOneJSONScan(t *testing.T) {
	const input = `{"seed":[" true hour maid "],"password":123456789}`
	const want = `{"seed":[" [REDACTED:mnemonic] "],"password":"[REDACTED:generic-keyword]"}`
	for _, tier := range []Tier{TierStandard, TierFull} {
		e := *theEngine
		scans := 0
		e.scanJSON = func(source *text) *jsonTextScan {
			scans++
			return scanJSONText(source)
		}
		for i := 1; i <= 2; i++ {
			mode := scanMode{tier: tier, maxChars: unbounded}
			if got := e.redactText(input, mode, newRecorder(&e)); got != want {
				t.Fatalf("tier %v: got %q; want %q", tier, got, want)
			}
			if scans != i {
				t.Fatalf("tier %v: %d scans for %d inputs; want one per input", tier, scans, i)
			}
		}
		opts := Options{Tier: tier}
		w := e.newWalker(opts, e.limits(opts), newRecorder(&e))
		if got := unitsToString(w.scanUnits(decodeUTF8(input))); got != want || scans != 3 {
			t.Fatalf("tier %v: leaf produced %q after %d total scans; want %q and three scans", tier, got, scans, want)
		}
	}
}

func TestMnemonicJSONSafetyOnStringLeaves(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, tier := range []Tier{TierStandard, TierFull} {
			const input = `{"note":"{\"password\":123456789}"}`
			const want = `{"note":"{\"password\":\"[REDACTED:generic-keyword]\"}"}`
			got, result, err := RedactJSON([]byte(input), Options{Mode: mode, Tier: tier})
			if err != nil || string(got) != want || len(result.Hits) != 1 || result.Hits[0].RuleID != "generic-keyword" || result.Hits[0].Count != 1 {
				t.Errorf("mode %v tier %v: got %q with hits %v and error %v; want %q and one generic-keyword hit", mode, tier, got, result.Hits, err, want)
			}
		}
	}
}

func mnemonicTestJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
