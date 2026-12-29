// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/ui"
)

// isTerminalInput keeps approval a human step: piped input cannot answer the prompt.
var isTerminalInput = func(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

const journalUsage = `Usage: agbr journal approve <code>

Let one Live View show the values typed by the agent, using the code its Journal panel displays.
Run it in a terminal on the machine whose "agbr mcp" started the browser session.
`

func runJournalCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("journal", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), journalUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 2 || fs.Arg(0) != "approve" {
		fmt.Fprint(ioCfg.stderr, journalUsage)
		return exitUsage
	}
	if !isTerminalInput(ioCfg.stdin) {
		fmt.Fprintln(ioCfg.stderr, "agbr journal approve has to be answered by a person at a terminal")
		return exitUsage
	}
	dir, err := ui.OwnerChannelDir()
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "agbr journal approve: %v\n", err)
		return exitRuntime
	}
	_, err = ui.ApproveViaOwnerChannel(ctx, dir, fs.Arg(1), func(request protocol.JournalApproval) bool {
		// %q: a session name is chosen by an agent and must not control the terminal.
		fmt.Fprintf(ioCfg.stdout, "Show the values typed in session %q to the Live View that asked? [y/N] ", request.SessionName)
		answer, _ := bufio.NewReader(ioCfg.stdin).ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		return answer == "y" || answer == "yes"
	})
	switch {
	case errors.Is(err, ui.ErrOwnerDeclined):
		fmt.Fprintln(ioCfg.stderr, "Not approved.")
		return exitRuntime
	case errors.Is(err, protocol.ErrJournalCodeNotFound):
		fmt.Fprintf(ioCfg.stderr, "agbr journal approve: %v. Run it on the machine whose agbr mcp started the session, while it is still running.\n", err)
		return exitRuntime
	case err != nil:
		fmt.Fprintf(ioCfg.stderr, "agbr journal approve: %v\n", err)
		return exitRuntime
	}
	fmt.Fprintln(ioCfg.stdout, "Approved. That Live View can see the values until its connection or the session ends.")
	return exitOK
}
