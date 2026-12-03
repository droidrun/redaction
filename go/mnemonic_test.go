package redaction

import (
	"encoding/json"
	"strings"
	"testing"
)

const testMnemonicMarker = "[REDACTED:mnemonic]"

var testMnemonicWords = []string{"pipe", "ability", "frown"}
var testMnemonicSeparators = []string{" ", "\t", ", ", ",, ; ", "; "}
var testMnemonicFields = []string{` hour: ok`, `,, "hour maid": "keep"`, `; "hour-of-day" := ok`}

func assertMnemonicText(t *testing.T, input, want string, mode Mode) {
	t.Helper()
	if got, _ := RedactText(input, Options{Mode: mode}); got != want {
		t.Fatalf("%v: redact %q = %q; want %q", mode, input, got, want)
	}
}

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

func TestMnemonicOrdinaryValuesAndPunctuationKeepFollowingBytes(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, field := range testMnemonicFields {
			for _, first := range []string{"zzz", "nonword", "https://example.test", "O'Brien family backup"} {
				assertMnemonicText(t, "mnemonic: "+first+field, "mnemonic: "+testMnemonicMarker+field, mode)
			}
			for _, gap := range testMnemonicSeparators {
				for _, punctuation := range []string{".", "!", "?", ")", "…"} {
					assertMnemonicText(t, "seed: "+strings.Join(testMnemonicWords, gap)+punctuation+field,
						"seed: "+testMnemonicMarker+punctuation+field, mode)
				}
			}
		}
	}
	assertMnemonicText(t, `mnemonic: "pipe hour: ok`, `mnemonic: "`+testMnemonicMarker+` hour: ok`, Compat)
}

func TestMnemonicApostrophesAfterTokenCharactersDoNotOpenStrings(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, prefix := range []string{"René's", "users'", "user2'", "name_'", "don't log"} {
			for _, list := range []string{"'pipe' 'hour' 'maid'", "'pipe, hour, maid, ability, able, about, above, absent, absorb, abstract, absurd, frown'"} {
				note := prefix + " seed: " + list
				masked := prefix + " seed: '" + testMnemonicMarker + "'"
				if strings.Contains(list, "' '") {
					masked += strings.Repeat(" '"+testMnemonicMarker+"'", 2)
				}
				assertMnemonicText(t, note, masked, mode)
				assertMnemonicText(t, `{"note":`+mnemonicTestJSON(t, note)+`,"hour":42}`,
					`{"note":`+mnemonicTestJSON(t, masked)+`,"hour":42}`, mode)
			}
		}
	}
}

func TestMnemonicKeepsWholeFollowingFieldPath(t *testing.T) {
	keys := []string{`address[city]`, `[hour]`, `address["zip code"][day]`, `address[city].hour`, `address[city]."town name"`,
		`address[city[name]]`, `address["zip\"code"]`, `address.city`, `hour-of-day`, `"hour maid"`, `'hour-of-day'`, `["hour"]`}
	for _, mode := range []Mode{Compat, Strict} {
		for _, key := range keys {
			for _, op := range []string{"=", " : ", " := "} {
				field := ", " + key + op + "Paris"
				assertMnemonicText(t, "mnemonic: pipe, [maid]"+field, "mnemonic: "+testMnemonicMarker+", ["+testMnemonicMarker+"]"+field, mode)
			}
		}
	}
}

func TestMnemonicAfterUnicodeLineSeparatorKeepsSiblingFields(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, value := range []string{"zzz", "pipe, hour, maid"} {
			note := "before\u2028mnemonic: " + value
			masked := "before\u2028mnemonic: " + testMnemonicMarker
			for _, key := range []string{"hour", "hour maid", "address[city]", "hour.of-day", `a"b`} {
				join := func(note string) string {
					return `{"note":` + mnemonicTestJSON(t, note) + `,` + mnemonicTestJSON(t, key) + `:42}`
				}
				input, want := join(note), join(masked)
				assertMnemonicText(t, input, want, mode)
				assertMnemonicText(t, "payload='"+input+"'", "payload='"+want+"'", mode)
				assertMnemonicText(t, mnemonicTestJSON(t, input), mnemonicTestJSON(t, want), mode)
			}
			for _, quote := range []string{"'", `"`, `\"`} {
				field := `, ` + quote + `hour maid` + quote + `: ok`
				assertMnemonicText(t, "note="+quote+note+quote+field, "note="+quote+masked+quote+field, mode)
			}
		}
	}
}

func TestMnemonicNestedJSONKeepsApostrophesAndTrailingEscapes(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, prefix := range []string{"don't discard: ", `say "hello": `} {
			input := `{"note":` + mnemonicTestJSON(t, prefix+`mnemonic: zzz\`) + `,"hour":42}`
			want := strings.Replace(input, "zzz", testMnemonicMarker, 1)
			for layer := 0; layer < 3; layer++ {
				assertMnemonicText(t, input, want, mode)
				input, want = mnemonicTestJSON(t, input), mnemonicTestJSON(t, want)
			}
		}
	}
}

func TestMnemonicRawJSONKeepsArraysAndSiblingFieldsParseable(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		const field = `, "hour maid":"keep"}`
		input := `{"seed": ["pipe", "ability", "frown", true]` + field
		want := `{"seed": ["` + testMnemonicMarker + `", "` + testMnemonicMarker + `", "` + testMnemonicMarker + `", true]` + field
		assertMnemonicText(t, input, want, mode)
		values := []string{mnemonicTestJSON(t, testMnemonicWords), mnemonicTestJSON(t, []string{strings.Join(testMnemonicWords, ", ")})}
		for _, gap := range append([]string{"\n", "\r"}, testMnemonicSeparators...) {
			values = append(values, mnemonicTestJSON(t, strings.Join(testMnemonicWords, gap)+",'"))
		}
		for _, key := range []string{"hour maid", "hour-of-day", `hour "maid"`} {
			field := ", " + mnemonicTestJSON(t, key) + ` : "keep"}`
			for _, value := range values {
				input := `{"seed": ` + value + field
				got, _ := RedactText(input, Options{Mode: mode})
				var decoded map[string]any
				if err := json.Unmarshal([]byte(got), &decoded); err != nil || decoded[key] != "keep" || !strings.HasSuffix(got, field) {
					t.Fatalf("redact %q = %q; lost JSON or following field", input, got)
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

func TestMnemonicRevision3a(t *testing.T) {
	const m = testMnemonicMarker
	cases := []struct{ input, want string }{
		{`mnemonic: ", pipe, hour, maid"`, `mnemonic: "` + m + `"`},
		{`seed: ["pipe", 'hour', maid]`, `seed: ["` + m + `", '` + m + `', ` + m + `]`},
		{`seed: "pipe", hour, maid`, `seed: "` + m + `", ` + m},
		{`mnemonic: "pipe nonsense hour"`, `mnemonic: "` + m + `"`},
		{`mnemonic: pipe, hour-: ok`, `mnemonic: ` + m + `, hour-: ok`},
		{`mnemonic: pipe, hour.1=ok`, `mnemonic: ` + m + `, hour.1=ok`},
		{`{"mnemonic": ["pipe", true]}`, `{"mnemonic": ["` + m + `", true]}`},
		{`["mnemonic:", true, "keep"]`, `["mnemonic:", true, "keep"]`},
	}
	for _, mode := range []Mode{Compat, Strict} {
		for _, tc := range cases {
			t.Run(tc.input, func(t *testing.T) { assertMnemonicText(t, tc.input, tc.want, mode) })
		}
	}
}

func TestMnemonicRevision3b(t *testing.T) {
	const m = testMnemonicMarker
	t.Run("quoted boolean is a word", func(t *testing.T) {
		for _, mode := range []Mode{Compat, Strict} {
			assertMnemonicText(t, `mnemonic: pipe, ", true", "maid"`, `mnemonic: `+m+`, ", `+m+`", "`+m+`"`, mode)
			assertMnemonicText(t, `seed: ", true, true, true"`, `seed: "`+m+`"`, mode)
		}
	})
	t.Run("punctuated key stays intact", func(t *testing.T) {
		for _, mode := range []Mode{Compat, Strict} {
			assertMnemonicText(t, `mnemonic: pipe, hour. : ok`, `mnemonic: `+m+`, hour. : ok`, mode)
		}
	})
}

func TestMnemonicRevision3c(t *testing.T) {
	const m = testMnemonicMarker
	cases := []struct{ input, want string }{
		{`["before mnemonic: pipe ", true, "keep"]`, `["before mnemonic: ` + m + ` ", true, "keep"]`},
		{`seed: pipe hour true maid`, `seed: ` + m},
		{`seed: "pipe", hour, true, maid`, `seed: "` + m + `", ` + m},
		{`{"mnemonic":[true,"pipe"]}`, `{"mnemonic":[true,"pipe"]}`},
		{`mnemonic: [ true, "pipe"]`, `mnemonic: [ true, "pipe"]`},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			for _, mode := range []Mode{Compat, Strict} {
				assertMnemonicText(t, tc.input, tc.want, mode)
			}
		})
	}
}

func TestMnemonicRevision3dReview(t *testing.T) {
	const m = testMnemonicMarker
	cases := []struct{ input, want string }{
		{`{"seed":["pipe","hour","maid"],"_":0}`, `{"seed":["` + m + `","` + m + `","` + m + `"],"_":0}`},
		{`seed: ", true, true, true"`, `seed: "` + m + `"`},
		{`seed: "[true] hour maid"`, `seed: "` + m + `"`},
		{`seed: "pipe hour maid"tag`, `seed: "` + m + `"` + m},
		{`{"note":"about mnemonic:","status":"keep"}`, `{"note":"about mnemonic:","status":"keep"}`},
		{`["mnemonic: pipe ", true, ", "]`, `["mnemonic: ` + m + ` ", true, ", "]`},
		{`["mnemonic:", ""]`, `["mnemonic:", ""]`},
		{`{"mnemonic":[["pipe"], true]}`, `{"mnemonic":[["` + m + `"], true]}`},
		{"{\"mnemonic\":[],\"hour\"\n:42}", "{\"mnemonic\":[],\"hour\"\n:42}"},
		{`mnemonic: zzz"pipe"`, `mnemonic: ` + m + `"pipe"`},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			for _, mode := range []Mode{Compat, Strict} {
				assertMnemonicText(t, tc.input, tc.want, mode)
			}
		})
	}
}

func TestMnemonicJSONSafetyFailsClosedOnUnsafeRetry(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		got, result := RedactText(`{"value":4111111111111111}`, Options{Mode: mode, PII: true})
		if got != `"[REDACTED:error]"` || len(result.Hits) != 1 || result.Hits[0].RuleID != "error" || result.Hits[0].Count != 1 {
			t.Fatalf("unsafe raw JSON value gave %q, hits %v", got, result.Hits)
		}
	}
}

func TestMnemonicJSONSafetyOnStringLeaves(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, tier := range []Tier{TierStandard, TierFull} {
			const input = `{"note":"{\"password\":123456789}"}`
			const want = `{"note":"\"[REDACTED:error]\""}`
			got, result, err := RedactJSON([]byte(input), Options{Mode: mode, Tier: tier})
			if err != nil || string(got) != want || len(result.Hits) != 1 || result.Hits[0].RuleID != "error" || result.Hits[0].Count != 1 {
				t.Errorf("mode %v tier %v: got %q with hits %v and error %v; want %q and one error hit", mode, tier, got, result.Hits, err, want)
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
	// This fixture encoder mirrors JSON.stringify for the literal U+2028 in the note.
	return strings.ReplaceAll(string(encoded), `\u2028`, "\u2028")
}
