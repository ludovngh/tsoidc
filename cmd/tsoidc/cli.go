package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/rules"
)

const usageHeader = `tsoidc — an OIDC bearer token in, a tailnet identity out.

Usage:
  TS_AUTHKEY=tskey-client-... tsoidc \
      --upstream http://grafana.your-tailnet.ts.net \
      --issuer https://token.actions.githubusercontent.com --audience tsoidc \
      --allow repository_owner=acme --tag tag:ci

  tsoidc --config tsoidc.yaml    # several issuers or rules
  tsoidc --config tsoidc.yaml --check   # validate, print the config hash, exit

TS_AUTHKEY is an OAuth client secret (any number of tag sets) or a tagged
auth key (one tag set). Flags override the config file.

Flags:
`

// errUsage reports a command line the flag package has already explained to the user.
var errUsage = errors.New("usage")

// options are the command line's choices about how to run, as opposed to what to serve.
type options struct {
	logJSON bool
	check   bool // validate and exit; see parseArgs
	version bool
}

// cliFlags are the flags that do not map one-to-one onto a Config field.
type cliFlags struct {
	options
	config    string
	issuer    string
	audiences stringList
	allow     stringList
	tags      stringList
}

// parseArgs turns the command line and environment into a validated Config.
//
// It parses twice: the first pass only finds --config, so the second can bind every
// flag on top of the file's values. A flag that is set overrides the file; one that is
// not leaves the file's value (or the default) alone.
//
// With --check and no credential in the environment, the checks that need one are
// skipped, so a config can be linted where the secret is not available. Serving always
// requires it.
func parseArgs(args []string, getenv func(string) string, stderr io.Writer) (config.Config, options, error) {
	scratch := config.Default()
	first, cli := newFlagSet(&scratch, stderr)
	if err := first.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config.Config{}, options{}, err
		}
		return config.Config{}, options{}, errUsage
	}
	if first.NArg() > 0 {
		return config.Config{}, options{}, fmt.Errorf("unexpected argument %q", first.Arg(0))
	}

	if cli.version {
		return config.Config{}, cli.options, nil
	}

	cfg := config.Default()
	if cli.config != "" {
		if err := config.LoadFile(cli.config, &cfg); err != nil {
			return config.Config{}, options{}, err
		}
	}
	second, cli := newFlagSet(&cfg, io.Discard)
	if err := second.Parse(args); err != nil {
		return config.Config{}, options{}, err // unreachable: same args, same flags as the first pass
	}
	if err := cli.apply(&cfg); err != nil {
		return config.Config{}, options{}, err
	}

	cfg.AuthKey = config.AuthKeyFromEnv(getenv)
	if cli.check && cfg.AuthKey == "" {
		return cfg, cli.options, cfg.ValidateEndpoints()
	}
	return cfg, cli.options, cfg.Validate()
}

func newFlagSet(cfg *config.Config, out io.Writer) (*flag.FlagSet, *cliFlags) {
	cli := &cliFlags{}
	fs := flag.NewFlagSet("tsoidc", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprint(out, usageHeader)
		fs.PrintDefaults()
	}

	fs.StringVar(&cli.config, "config", "", "YAML config `file`, for several issuers or rules")
	fs.StringVar(&cfg.Upstream, "upstream", cfg.Upstream, "`URL` of the service on the tailnet")
	fs.StringVar(&cli.issuer, "issuer", "", "OIDC issuer `URL` to accept tokens from")
	fs.Var(&cli.audiences, "audience", "accepted token `audience` (repeatable, required with --issuer)")
	fs.Var(&cli.allow, "allow", "require `claim=value` in the token; trailing * is a prefix match (repeatable: claims AND, values OR)")
	fs.Var(&cli.tags, "tag", "tailnet `tag` a matching caller borrows (repeatable)")
	fs.StringVar(&cfg.Listen, "listen", cfg.Listen, "`address` to listen on")
	fs.BoolVar(&cfg.PassAuthorization, "pass-authorization", cfg.PassAuthorization, "forward the caller's bearer token upstream")
	fs.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "tsnet state `dir` (disposable)")
	fs.StringVar(&cfg.HostnamePrefix, "hostname-prefix", cfg.HostnamePrefix, "node name `prefix`")
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", cfg.IdleTimeout, "close a node unused for this long")
	fs.BoolVar(&cli.logJSON, "log-json", false, "log as JSON")
	fs.BoolVar(&cli.check, "check", false, "validate the config, print its hash, and exit")
	fs.BoolVar(&cli.version, "version", false, "print the version and exit")
	return fs, cli
}

// apply turns --issuer/--audience into the issuer and --allow/--tag into the rule. Each
// pair comes either from flags or from the file, never both: merging two sources of
// rules would make "which rule matched" a question about precedence.
func (f *cliFlags) apply(cfg *config.Config) error {
	if f.issuer != "" || len(f.audiences) > 0 {
		if f.issuer == "" {
			return errors.New("--audience needs --issuer")
		}
		if len(cfg.Issuers) > 0 {
			return errors.New("--issuer conflicts with issuers in the config file; use one or the other")
		}
		cfg.Issuers = []config.Issuer{{Issuer: f.issuer, Audiences: f.audiences}}
	}

	if len(f.allow) > 0 || len(f.tags) > 0 {
		if len(cfg.Rules) > 0 {
			return errors.New("--allow/--tag conflict with rules in the config file; use one or the other")
		}
		claims, err := parseAllow(f.allow)
		if err != nil {
			return err
		}
		cfg.Rules = []rules.Rule{{Name: "cli", Claims: claims, Tags: f.tags}}
	}
	return nil
}

// parseAllow groups claim=value pairs by claim, which gives them the same meaning as a
// rule in the file: different claims AND, values of one claim OR.
func parseAllow(specs []string) (map[string][]string, error) {
	claims := map[string][]string{}
	for _, s := range specs {
		name, value, ok := strings.Cut(s, "=")
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("--allow %q: want claim=value", s)
		}
		claims[name] = append(claims[name], value)
	}
	return claims, nil
}

// stringList is a repeatable flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
