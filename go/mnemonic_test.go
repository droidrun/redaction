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
