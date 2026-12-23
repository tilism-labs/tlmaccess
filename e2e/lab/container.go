package lab

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
)

type Container struct {
	Name string

	// tmpfs is the mounts that [Lab.Start] gave the container as tmpfs, which [Container.Put] refuses to write under.
	tmpfs []string
}

// startTmpfs is the tmpfs mounts of a container that [Lab.Start] makes, in the form of `docker run --tmpfs`. Both the flags
// and the paths that [Container.Put] refuses are made from it, so that they agree.
var startTmpfs = []string{"/run:mode=755,exec", "/run/lock", "/tmp:mode=1777,exec"}

const defaultMemory = "512m"

// Option changes how [Lab.Start] and [Lab.Run] start a container. With none, a container has no network, no environment
// beyond its image's, and the default memory limit.
type Option func(*options)

type options struct {
	network *Network
	env     []string
	memory  string
	err     error
}

func (o *options) refuse(err error) {
	if o.err == nil {
		o.err = err
	}
}

// OnNetwork joins the container to n, where it reaches the other containers of n and the VM's address on n, and nothing beyond the VM. [Lab.Start] and [Lab.Run] refuse a
// Network with no name, because Docker takes it as the default bridge, which reaches the internet.
func OnNetwork(n *Network) Option {
	return func(o *options) { o.network = n }
}

// Env sets environment variables of the container, each as KEY=value, for test data only, because a value shows in
// `docker inspect`. An entry without "=" is refused, because the Docker CLI copies that variable from the test process,
// which on CI can hold a token.
func Env(vars ...string) Option {
	return func(o *options) {
		for _, v := range vars {
			if !strings.Contains(v, "=") {
				o.refuse(fmt.Errorf("lab: Env entry %q has no \"=\", and Docker would copy that variable from the test process", v))
				return
			}
		}
		o.env = append(o.env, vars...)
	}
}

// Memory sets the container's memory limit, in Docker's notation, in place of the default of 512m. A limit that does not
// start with a digit from 1 to 9 is refused, because 0 and a negative number remove the limit.
func Memory(limit string) Option {
	return func(o *options) {
		if limit == "" || limit[0] < '1' || limit[0] > '9' {
			o.refuse(fmt.Errorf("lab: Memory %q does not start with a positive number", limit))
			return
		}
		o.memory = limit
	}
}

// Start runs the image tagged tag as the container name, under init, with no network unless [OnNetwork] joins one and no
// capability beyond Docker's default set, except CAP_SYS_PTRACE under sysvinit and systemd. A systemd container shares the
// VM's cgroup namespace with the hierarchy read-write, because systemd as PID 1 makes its own cgroups.
func (l *Lab) Start(ctx context.Context, name, tag string, init Init, opts ...Option) (*Container, error) {
	var args, mounts []string
	for _, m := range startTmpfs {
		args = append(args, "--tmpfs", m)
		mount, _, _ := strings.Cut(m, ":")
		mounts = append(mounts, mount)
	}
	switch init {
	case Systemd:
		// journald reads /proc/PID/exe for a line's _EXE, which the host's login proof matches on, and needs CAP_SYS_PTRACE
		// for it as start-stop-daemon does below.
		args = append(args, "--cgroupns", "host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--cap-add", "SYS_PTRACE")
	case OpenRC:
	case Sysvinit:
		// start-stop-daemon --exec reads /proc/PID/exe to tell sync's process from another, and root may read the link of a
		// process of another uid only with CAP_SYS_PTRACE, which Docker's default set lacks.
		args = append(args, "--cap-add", "SYS_PTRACE")
	}
	c, err := l.run(ctx, name, tag, args, opts)
	if c != nil {
		c.tmpfs = mounts
	}
	return c, err
}

// Run starts the image tagged tag as the container name with the image's own entrypoint, under the same label, network rule
// and limits as Start. It runs an image that the caller has already built or pulled, because [Lab.Image] builds only the
// lab's own Dockerfiles.
func (l *Lab) Run(ctx context.Context, name, tag string, opts ...Option) (*Container, error) {
	return l.run(ctx, name, tag, nil, opts)
}

func (l *Lab) run(ctx context.Context, name, tag string, extra []string, opts []Option) (*Container, error) {
	o := options{memory: defaultMemory}
	for _, opt := range opts {
		opt(&o)
	}
	if o.err != nil {
		return nil, o.err
	}
	network := "none"
	if o.network != nil {
		if o.network.name == "" {
			return nil, errors.New("lab: a Network that Lab.Network did not make, and Docker would put the container on the default bridge")
		}
		network = o.network.Name()
	}
	args := []string{"run", "-d", "--name", name, "--label", Label + "=" + l.id, "--network", network,
		"--memory", o.memory, "--pids-limit", "512"}
	for _, v := range o.env {
		args = append(args, "-e", v)
	}
	res, err := docker(ctx, nil, append(append(args, extra...), tag)...)
	switch {
	case err != nil:
		return nil, fmt.Errorf("lab: start %s: %w", name, err)
	case res.Exit != 0:
		return nil, fmt.Errorf("lab: start %s: exit %d: %s", name, res.Exit, bytes.TrimSpace(res.Stderr))
	}
	return &Container{Name: name}, nil
}

// Cmd is 1 command to run in a container: the program and its arguments, the account it runs as ("" for the image's
// default, root), and its standard input.
type Cmd struct {
	User  string
	Stdin []byte
	Argv  []string
}

// Exec runs cmd in the container. A command that exits nonzero is a Result, and Docker's own failure is an error.
func (c *Container) Exec(ctx context.Context, cmd Cmd) (Result, error) {
	args := []string{"exec", "-i"}
	if cmd.User != "" {
		args = append(args, "-u", cmd.User)
	}
	args = append(args, c.Name)
	return docker(ctx, cmd.Stdin, append(args, cmd.Argv...)...)
}

// File is a file to put in a container, owned by root.
type File struct {
	Path string
	Data []byte
	Mode int64
}

// Put writes files into the container, which must hold each file's directory already, owned by root and with the exact mode.
// A file under a tmpfs mount of a container that [Lab.Start] made is refused, because `docker cp` writes it where the
// container's processes do not see it.
func (c *Container) Put(ctx context.Context, files ...File) error {
	for _, f := range files {
		p := path.Clean("/" + f.Path)
		for _, mount := range c.tmpfs {
			if p == mount || strings.HasPrefix(p, mount+"/") {
				return fmt.Errorf("lab: put %s: it is under %s, a tmpfs mount of %s, where a copy is lost; put it elsewhere, or write it with Exec", f.Path, mount, c.Name)
			}
		}
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(f.Path, "/"), Mode: f.Mode, Size: int64(len(f.Data))}); err != nil {
			return fmt.Errorf("lab: put %s: %w", f.Path, err)
		}
		if _, err := tw.Write(f.Data); err != nil {
			return fmt.Errorf("lab: put %s: %w", f.Path, err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("lab: put: %w", err)
	}
	res, err := docker(ctx, buf.Bytes(), "cp", "-", c.Name+":/")
	switch {
	case err != nil:
		return fmt.Errorf("lab: put into %s: %w", c.Name, err)
	case res.Exit != 0:
		return fmt.Errorf("lab: put into %s: exit %d: %s", c.Name, res.Exit, bytes.TrimSpace(res.Stderr))
	}
	return nil
}

func (c *Container) Logs(ctx context.Context) string {
	res, _ := docker(ctx, nil, "logs", c.Name)
	return res.Combined()
}

// State is the container's exit code, whether the kernel killed it for memory, and the error that Docker recorded.
func (c *Container) State(ctx context.Context) string {
	res, _ := docker(ctx, nil, "inspect", "-f", "status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}", c.Name)
	return strings.TrimSpace(res.Combined())
}

// Remove stops the container and removes it with its volumes. A container that does not exist is no error, and any other
// nonzero exit is, so that a leaked container fails the test that left it.
func (c *Container) Remove(ctx context.Context) error {
	res, err := docker(ctx, nil, "rm", "-f", "-v", c.Name)
	if err == nil && res.Exit != 0 {
		err = fmt.Errorf("docker rm: exit %d: %s", res.Exit, bytes.TrimSpace(res.Stderr))
	}
	return err
}
