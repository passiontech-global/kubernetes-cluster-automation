package fencing

import (
	"context"
	"strings"
	"testing"
)

func FuzzParseStdin(f *testing.F) {
	f.Add("api_key=abc\naction=status\nplug=node-1\n")
	f.Add("# comment\n\nflag_only\n  --power_timeout = 10  \n")
	f.Add("=nokey\nkey=\n")
	f.Add("o=off\nn=123\nl=user\np=pass\n")

	f.Fuzz(func(t *testing.T, input string) {
		got, err := ParseStdin(strings.NewReader(input))
		if err != nil {
			return
		}
		if got == nil {
			t.Fatal("ParseStdin returned nil map with nil error")
		}
	})
}

func FuzzParseArgs(f *testing.F) {
	spec := AgentSpec{
		Name: "fence_fuzz",
		Params: []ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: "https://api.example.com"},
			{Name: "api_key", LongOpt: "api-key", Required: true},
		},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) {
			return nil, nil
		},
	}

	f.Add("--api-key=k", "-o", "status", "--plug=n1")
	f.Add("--insecure", "false", "--power-timeout=10", "--delay=0")
	f.Add("--unknown=1", "", "", "")
	f.Add("-on1", "-q", "-v", "--off-confirm-count=2")
	f.Add("--", "--api-key", "k", "")

	f.Fuzz(func(t *testing.T, a1, a2, a3, a4 string) {
		var args []string
		for _, a := range []string{a1, a2, a3, a4} {
			if a != "" {
				args = append(args, a)
			}
		}
		opts, err := ParseArgs(spec, args, nil)
		if err != nil {
			return
		}
		if opts.Values == nil {
			t.Fatal("ParseArgs returned nil Values map with nil error")
		}
	})
}
