package redaction

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

type nameString string

type attribute struct{ Name string }

func TestKeyVerdict(t *testing.T) {
	cases := map[string]Verdict{
		"password":      VerdictAny,
		"pin":           VerdictAny,
		"x-auth-token":  VerdictAny,
		"tokens":        VerdictString,
		"max_tokens":    VerdictString,
		"prompt_tokens": VerdictString,
		"name":          VerdictNone,
		"secretary":     VerdictNone,
		"":              VerdictNone,
	}
	for key, want := range cases {
		if got := KeyVerdict(key); got != want {
			t.Errorf("%q: got %v, want %v", key, got, want)
		}
	}
}

func TestVerdictNamesAreTheSpecStrings(t *testing.T) {
	names := map[Verdict]string{VerdictNone: "none", VerdictString: "string", VerdictAny: "any"}
	for verdict, want := range names {
		if verdict.String() != want {
			t.Errorf("got %q, want %q", verdict.String(), want)
		}
	}
}

func TestRedactField(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value any
		want  any
	}{
		{"secret string", "password", "hunter2xx", "[REDACTED:key-context]"},
		{"secret string, plural key", "tokens", "abc", "[REDACTED:key-context]"},
		{"empty string stays", "api_key", "", ""},
		{"placeholder stays", "token", "[REDACTED:key-context]", "[REDACTED:key-context]"},
		{"plain string is scanned", "note", "password=" + secretValue, "password=" + keyword},
		{"clean string stays", "note", "all fine here", "all fine here"},
		{"count stays", "max_tokens", 100, 100},
		{"count stays, float", "prompt_tokens", 12.5, 12.5},
		{"number under a secret key", "pin", 1234, "[REDACTED:key-context]"},
		{"uint8 under a secret key", "pin", uint8(7), "[REDACTED:key-context]"},
		{"float under a secret key", "password", 1.5, "[REDACTED:key-context]"},
		{"json.Number under a secret key", "pin", json.Number("1234"), "[REDACTED:key-context]"},
		{"json.Number elsewhere", "latency_ms", json.Number("42"), json.Number("42")},
		{"number elsewhere", "latency_ms", 42, 42},
		{"named string type", "password", nameString("hunter2xx"), "[REDACTED:key-context]"},
		{"named seed string", "SEED", nameString("abandon ability able about"), "[REDACTED:key-context]"},
		{"seed with whitespace", "seed", "\tAbandon  ability\table.", "[REDACTED:key-context]"},
		{"seed with partial third word", "seed", "abandon ability able_suffix", "abandon ability able_suffix"},
		{"ordinary seed stays", "seed", "abandon ability not-a-word", "abandon ability not-a-word"},
		{"numeric seed stays", "seed", 42, 42},
		{"bool stays", "password", true, true},
		{"nil stays", "password", nil, nil},
		{"struct stays", "password", attribute{"x"}, attribute{"x"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := RedactField(c.key, c.value); got != c.want {
				t.Fatalf("got %#v, want %#v", got, c.want)
			}
		})
	}
}

func TestRedactFieldRejectsOversizedNoteBeforeAllocatingUnits(t *testing.T) {
	maxChars := theEngine.limits(Options{}).maxChars
	text := strings.Repeat("a", 3*maxChars+1)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := RedactField("note", text)
	runtime.ReadMemStats(&after)
	if got != "[REDACTED:size-limit]" {
		t.Fatal("oversized field did not return the size-limit marker")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated >= uint64(len(text)) {
		t.Fatalf("oversized field allocated %d bytes; want less than the %d-byte input", allocated, len(text))
	}
}

func TestRedactFieldRejectsOversizedSeed(t *testing.T) {
	maxChars := theEngine.limits(Options{}).maxChars
	spaces := strings.Repeat(" ", 3*maxChars+1)
	for _, tc := range []struct{ name, value string }{
		{"whitespace only", spaces},
		{"valid prefix", "abandon ability able " + spaces},
		{"seed words beyond character limit", strings.Repeat(" ", maxChars) + "abandon ability able"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactField("seed", tc.value); got != "[REDACTED:size-limit]" {
				t.Fatal("oversized seed did not return the size-limit marker")
			}
		})
	}
}

func TestRedactFieldMasksPaddedMultilineSeed(t *testing.T) {
	value := strings.Repeat(" ", 256) +
		"abandon abandon abandon abandon abandon abandon\nabandon abandon abandon abandon abandon about"
	if got := RedactField("seed", value); got != "[REDACTED:key-context]" {
		t.Fatal("padded multiline seed did not return the key-context marker")
	}
}

func TestRedactFieldAgreesWithRedactJSON(t *testing.T) {
	members := map[string]string{
		"password": `"hunter2xx"`, "max_tokens": `100`, "pin": `1234`,
		"note": `"password=` + secretValue + `"`, "seed": `"abandon ability able about"`,
	}
	values := map[string]any{
		"password": "hunter2xx", "max_tokens": 100, "pin": 1234, "note": "password=" + secretValue,
		"seed": "abandon ability able about",
	}
	for key, literal := range members {
		out, _, err := RedactJSON([]byte(`{"`+key+`":`+literal+`}`), Options{})
		if err != nil {
			t.Fatal(err)
		}
		field, err := json.Marshal(map[string]any{key: RedactField(key, values[key])})
		if err != nil || string(out) != string(field) {
			t.Fatalf("%s: RedactJSON gave %s, RedactField gave %s", key, out, field)
		}
	}
}
