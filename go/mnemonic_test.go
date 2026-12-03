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
	wrappers := [][2]string{{"", ""}, {"'", "'"}, {`"`, `"`}, {"[", "]"}}
	for _, mode := range []Mode{Compat, Strict} {
		for _, gap := range testMnemonicSeparators {
			for i, first := range wrappers {
				for j, second := range wrappers {
					if strings.TrimSpace(gap) == "" && (i == 1 || i == 2) && j == 0 {
						continue // A standalone quote followed by whitespace and bare prose is not a list.
					}
					for _, third := range wrappers {
						list := first[0] + testMnemonicWords[0] + first[1] + gap + second[0] + testMnemonicWords[1] + second[1] + gap + third[0] + testMnemonicWords[2] + third[1]
						for _, field := range testMnemonicFields {
							input := "seed: " + list + field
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
			for _, first := range []string{"zzz", "nonword", "https://example.test", `zzz "private note"`} {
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
	assertMnemonicText(t, `mnemonic: "zzz hour: ok`, `mnemonic: "`+testMnemonicMarker+` hour: ok`, Compat)
}

func TestMnemonicApostrophesAfterTokenCharactersDoNotOpenStrings(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, prefix := range []string{"users'", "user2'", "name_'", "don't log"} {
			for _, list := range []string{"'pipe' 'hour' 'maid'", "'pipe, hour, maid, ability, able, about, above, absent, absorb, abstract, absurd, frown'"} {
				note := prefix + " seed: " + list
				masked := prefix + " seed: '" + testMnemonicMarker + "'"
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
				assertMnemonicText(t, "mnemonic: pipe, [maid]"+field, "mnemonic: "+testMnemonicMarker+field, mode)
			}
		}
	}
}

func TestMnemonicEnclosingStringsKeepSiblingFields(t *testing.T) {
	for _, mode := range []Mode{Compat, Strict} {
		for _, value := range []string{"zzz", "pipe, hour, maid"} {
			note := "before mnemonic: " + value
			masked := "before mnemonic: " + testMnemonicMarker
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
		values := []string{mnemonicTestJSON(t, testMnemonicWords)}
		for _, gap := range testMnemonicSeparators {
			if gap != "\t" { // JSON encodes tabs as escapes rather than list-gap units.
				values = append(values, mnemonicTestJSON(t, strings.Join(testMnemonicWords, gap)+",'"))
			}
		}
		for _, key := range []string{"hour maid", "hour-of-day", `hour "maid"`} {
			field := ", " + mnemonicTestJSON(t, key) + ` : "keep"}`
			for _, value := range values {
				input := `{"seed": ` + value + field
				masked := `"` + testMnemonicMarker + `"`
				if value[0] == '[' {
					masked = "[" + masked + "]"
				}
				assertMnemonicText(t, input, `{"seed": `+masked+field, mode)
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
