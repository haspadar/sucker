package hobot

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Run executes the Hobot command and returns its process exit status.
func Run(args []string) int {
	if len(args) == 0 {
		return usage()
	}
	var err error
	switch args[0] {
	case "diagnose":
		err = diagnoseCommand(args[1:], os.Stdout, os.Stderr)
		if err == flag.ErrHelp {
			return 0
		}
	case "serve":
		err = serveCommand(args[1:])
	case "fetch":
		err = fetchCommand(args[1:], os.Stdout)
		if err == flag.ErrHelp {
			return 0
		}
	default:
		return usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func usage() int {
	fmt.Fprintln(os.Stderr, "Использование: hobot fetch <url>, hobot serve или hobot diagnose --help")
	return 1
}

func fetchCommand(args []string, out io.Writer) error {
	c := shippedConfiguration()
	flags := flag.NewFlagSet("fetch", flag.ContinueOnError)
	options := addConfigurationFlags(flags)
	flags.IntVar(&c.Fetch.TimeoutMS, "timeout-ms", c.Fetch.TimeoutMS, "тайм-аут прямого GET, мс")
	if err := parseConfiguration(flags, args, &c, options); err != nil {
		return err
	}
	if options.print {
		return printConfiguration(out, c)
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("использование: hobot fetch [параметры] <url>")
	}
	client := http.Client{Timeout: time.Duration(c.Fetch.TimeoutMS) * time.Millisecond}
	response, err := client.Get(flags.Arg(0))
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, response.Body)
	return errors.Join(copyErr, response.Body.Close())
}

func serveCommand(args []string) error {
	c := shippedConfiguration()
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	options := addConfigurationFlags(flags)
	addServeFlags(flags, &c)
	if err := parseConfiguration(flags, args, &c, options); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return configurationError("serve")
	}
	if options.print {
		return printConfiguration(os.Stdout, c)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := c.Serve
	solver := solverConfig{baseURL: s.FlareSolverr, timeout: s.SolverTimeout.Duration, attempts: s.SolverAttempts, backoff: s.SolverBackoff.Duration}
	return serve(ctx, s.Addr, solver, s.Headed, s.AllowWildcard, s.HostConcurrency, s.PlainBase64Limit, c.proxyConfig())
}
