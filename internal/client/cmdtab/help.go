package cmdtab

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

func (e *Entry) row() string { return strings.TrimSpace(e.Name + " " + e.Args) }

func (e *Entry) listedFirst(modes Set) bool {
	want := Shared | modes
	if modes&Agent != 0 {
		want |= Plumbing
	}
	return e.Sets&want != 0
}

func columns(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 3, ' ', 0) }

// writeHelp prints every command that isn't hidden, those of the machine's modes first. With no modes the shared
// commands come first.
func (t Table) writeHelp(w io.Writer, modes Set) {
	say(w, "%s\n\nUsage: tlmaccess [--state DIR] [--agent-dir DIR] COMMAND [ARGS]\n", Description)
	for _, first := range []bool{true, false} {
		tw := columns(w)
		title := "Commands:"
		if !first {
			title = "Other commands:"
		}
		titled := false
		for i := range t {
			if e := &t[i]; !e.Hidden && e.listedFirst(modes) == first {
				if !titled {
					say(tw, "\n%s\n", title)
					titled = true
				}
				say(tw, "  %s\t%s\n", e.row(), e.Summary)
			}
		}
		_ = tw.Flush()
	}
	say(w, "\nRun tlmaccess help COMMAND for a command's flags and an example, or tlmaccess help exit-codes.\n")
}

// under returns the visible commands below a noun such as "host", in table order. It also decides whether a word is a
// noun at all, so a noun whose commands are all hidden, such as "policy", is not one.
func (t Table) under(noun string) []*Entry {
	var found []*Entry
	for i := range t {
		if e := &t[i]; !e.Hidden && strings.HasPrefix(e.Name, noun+" ") {
			found = append(found, e)
		}
	}
	return found
}

func (t Table) isNoun(word string) bool { return len(t.under(word)) > 0 }

func writeCommands(w io.Writer, entries []*Entry) {
	tw := columns(w)
	say(tw, "\nCommands:\n")
	for _, e := range entries {
		say(tw, "  %s\t%s\n", e.row(), e.Summary)
	}
	_ = tw.Flush()
}

func (t Table) writeEntry(w io.Writer, e *Entry) {
	say(w, "Usage: tlmaccess %s [FLAGS]\n\n%s\n", e.row(), e.Summary)
	if sub := t.under(e.Name); len(sub) > 0 {
		writeCommands(w, sub)
	}
	tw := columns(w)
	say(tw, "\nFlags:\n")
	if e.Raw == RawPass {
		say(tw, "  (the arguments after the command name are passed on unparsed)\n")
	}
	for _, f := range append(e.allFlags(), globals()...) {
		spec := "--" + f.Name
		if f.Kind != Bool {
			spec += " " + strings.TrimSpace(f.Value+" ")
		}
		if f.Repeat {
			spec += "..."
		}
		say(tw, "  %s\t%s\n", strings.TrimSpace(spec), f.Help)
	}
	_ = tw.Flush()
	if e.Example != "" {
		say(w, "\nExample:\n  %s\n", e.Example)
	}
}

func (t Table) writeNoun(w io.Writer, noun string) {
	say(w, "Usage: tlmaccess %s COMMAND\n", noun)
	writeCommands(w, t.under(noun))
}

func writeExitCodes(w io.Writer) {
	say(w, "Exit codes, the same for every command (hook keeps its tool's codes):\n")
	for _, c := range exitCodes() {
		say(w, "  %d  %s\n", c.code, c.meaning)
	}
}

func helpHandler(_ context.Context, c *Call) error {
	topic := strings.Join(c.Args, " ")
	switch e := c.Table.find(topic); {
	case topic == "" && c.local():
		c.Table.withoutService().writeHelp(c.Stdout, c.Modes)
	case topic == "":
		c.Table.writeHelp(c.Stdout, c.Modes)
	case topic == "exit-codes":
		writeExitCodes(c.Stdout)
	case e != nil:
		c.Table.writeEntry(c.Stdout, e)
	case c.Table.isNoun(topic):
		c.Table.writeNoun(c.Stdout, topic)
	default:
		return &ExitError{ExitUsage, fmt.Errorf("%w %q. Run tlmaccess help to list the commands", ErrUnknownCommand, topic)}
	}
	return nil
}
