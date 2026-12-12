package jsonpointer

import "testing"

func TestReadJSONPointer(t *testing.T) {
	const body = `{"a/b":{"~thing":[null,9007199254740993]},"":false}`
	document, err := Parse(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		path string
		want string
	}{
		{"/a~1b/~0thing/0", "null"},
		{"/a~1b/~0thing/1", "9007199254740993"},
		{"/", "false"},
		{"", `{"a/b":{"~thing":[null,9007199254740993]},"":false}`},
	} {
		t.Run(test.path, func(t *testing.T) {
			got, err := document.Read(t.Context(), test.path, 4<<20)
			if err != nil || string(got) != test.want {
				t.Fatalf("got %s, error %v, want %s", got, err, test.want)
			}
		})
	}
	for _, path := range []string{"/missing", "/a~1b/~0thing/01", "/a~1b/~0thing/-", "/a~1b/~0thing/-1"} {
		if _, err := document.Read(t.Context(), path, 4<<20); err == nil {
			t.Errorf("pointer %q unexpectedly resolved", path)
		}
	}
	for _, path := range []string{"contact/phone", "/wrong~2", "/incomplete~"} {
		if Valid(path) {
			t.Errorf("pointer %q unexpectedly accepted", path)
		}
	}
	for _, invalid := range []string{"{} {}", `{"phone":"123"} {}`, `{"x":1} garbage`, `{"item":1,"item":2}`} {
		if _, err := Parse(t.Context(), invalid); err == nil {
			t.Errorf("invalid JSON %q unexpectedly accepted", invalid)
		}
	}
}
