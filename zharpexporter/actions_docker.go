package zharpexporter

// Container actions through the Docker Engine API on its local socket (no docker CLI): restart
// and stop ask Docker to send the container's stop signal (SIGTERM unless it sets another) and
// SIGKILL after the grace period; kill sends SIGKILL; start starts it. Plain net/http with a
// unix-socket dialer (on Windows, Docker's named pipe; on macOS the socket of the Docker that
// runs, macDockerSocket); no Docker SDK. DOCKER_HOST may name
// another unix socket or npipe, or a plain tcp://host:port (TLS is not supported here).

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultDockerSocket = "/var/run/docker.sock"
	defaultDockerPipe   = "npipe:////./pipe/docker_engine"
)

// defaultDockerHost is where Docker listens when DOCKER_HOST doesn't say: its socket, or on
// Windows its named pipe.
func defaultDockerHost() string {
	switch runtime.GOOS {
	case "windows":
		return defaultDockerPipe
	case "darwin":
		return "unix://" + macDockerSocket()
	}
	return "unix://" + defaultDockerSocket
}

// macUsersDir is where macOS keeps people's home folders; tests point it elsewhere.
var macUsersDir = "/Users"

// macDockerSocket is the Docker socket on a Mac: /var/run/docker.sock when there is one (Docker
// Desktop's "allow the default socket", or a daemon run as root); otherwise the socket of the
// Docker the person signed in at the screen runs (Docker Desktop, OrbStack or Colima, in their
// home folder), only when that person owns it.
func macDockerSocket() string {
	if _, err := os.Stat(defaultDockerSocket); err == nil {
		return defaultDockerSocket
	}
	uid := consoleUID()
	if uid < 0 {
		return defaultDockerSocket
	}
	homes, _ := os.ReadDir(macUsersDir)
	for _, h := range homes {
		if !h.IsDir() {
			continue
		}
		for _, rel := range []string{".docker/run/docker.sock", ".orbstack/run/docker.sock", ".colima/default/docker.sock"} {
			p := macUsersDir + "/" + h.Name() + "/" + rel
			if fileOwner(p) == uid {
				return p
			}
		}
	}
	return defaultDockerSocket
}

// dockerPipePath turns npipe:////./pipe/docker_engine into \\.\pipe\docker_engine.
func dockerPipePath(u *url.URL) string { return strings.ReplaceAll(u.Path, "/", `\`) }

// dockerAPI talks to the Docker Engine over HTTP.
type dockerAPI struct {
	base string
	hc   *http.Client
	err  error // why there is no usable endpoint
}

// newDockerAPI is the local Docker Engine, from DOCKER_HOST or the default socket.
func newDockerAPI() *dockerAPI {
	host := strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	if host == "" {
		host = defaultDockerHost()
	}
	u, err := url.Parse(host)
	if err != nil {
		return &dockerAPI{err: fmt.Errorf("DOCKER_HOST %q is not a URL", host)}
	}
	switch u.Scheme {
	case "unix":
		sock := u.Path
		// On a Mac without DOCKER_HOST, the socket follows whoever is signed in: found again at
		// each connection.
		macDefault := runtime.GOOS == "darwin" && strings.TrimSpace(os.Getenv("DOCKER_HOST")) == ""
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				if macDefault {
					return d.DialContext(ctx, "unix", macDockerSocket())
				}
				return d.DialContext(ctx, "unix", sock)
			},
			MaxIdleConns:    2,
			IdleConnTimeout: 30 * time.Second,
		}
		return &dockerAPI{base: "http://docker", hc: &http.Client{Transport: tr}}
	case "npipe":
		pipe := dockerPipePath(u)
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialPipe(ctx, pipe)
			},
			MaxIdleConns:    2,
			IdleConnTimeout: 30 * time.Second,
		}
		return &dockerAPI{base: "http://docker", hc: &http.Client{Transport: tr}}
	case "tcp", "http":
		if os.Getenv("DOCKER_TLS_VERIFY") != "" {
			return &dockerAPI{err: errors.New("DOCKER_HOST with TLS is not supported for actions; use the local socket")}
		}
		return &dockerAPI{base: "http://" + u.Host, hc: &http.Client{}}
	}
	return &dockerAPI{err: fmt.Errorf("DOCKER_HOST scheme %q is not supported for actions", u.Scheme)}
}

// dockerError is an answer from Docker that isn't a success.
type dockerError struct {
	Status  int
	Message string
}

func (e *dockerError) Error() string { return e.Message }

func (d *dockerAPI) call(ctx context.Context, method, path string, q url.Values) ([]byte, http.Header, error) {
	if d.err != nil {
		return nil, nil, d.err
	}
	u := d.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("can't reach Docker (%v)", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		var m struct {
			Message string `json:"message"`
		}
		msg := strings.TrimSpace(string(body))
		if json.Unmarshal(body, &m) == nil && m.Message != "" {
			msg = m.Message
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, nil, &dockerError{Status: resp.StatusCode, Message: msg}
	}
	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.Header, errNotModified
	}
	return body, resp.Header, nil
}

// errNotModified: Docker had nothing to do (already started, already stopped).
var errNotModified = errors.New("not modified")

func containerPath(name, verb string) string {
	p := "/containers/" + url.PathEscape(name)
	if verb != "" {
		p += "/" + verb
	}
	return p
}

// inspect is GET /containers/<name>/json.
func (d *dockerAPI) inspect(ctx context.Context, name string) (*dockerInspect, error) {
	ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, _, err := d.call(ictx, http.MethodGet, containerPath(name, "json"), nil)
	if err != nil {
		return nil, err
	}
	var in dockerInspect
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("Docker answered inspect with something unexpected")
	}
	return &in, nil
}

// containerOp runs one container built-in. note is what to say when Docker had nothing to do.
func (d *dockerAPI) containerOp(ctx context.Context, id, name string, grace int) (note string, err error) {
	q := url.Values{}
	verb := ""
	switch id {
	case "restart-container":
		verb = "restart"
		q.Set("t", strconv.Itoa(grace))
	case "stop-container":
		verb = "stop"
		q.Set("t", strconv.Itoa(grace))
	case "start-container":
		verb = "start"
	case "kill-container":
		verb = "kill"
		q.Set("signal", "SIGKILL")
	default:
		return "", fmt.Errorf("no container operation %q", id)
	}
	_, _, err = d.call(ctx, http.MethodPost, containerPath(name, verb), q)
	if errors.Is(err, errNotModified) {
		if verb == "start" {
			return name + " was already running", nil
		}
		return name + " was already stopped", nil
	}
	return "", err
}

// logs are the container's output since a time, both streams.
func (d *dockerAPI) logs(ctx context.Context, name string, since time.Time) ([]byte, error) {
	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("since", strconv.FormatInt(since.Unix(), 10))
	q.Set("tail", "200")
	body, hdr, err := d.call(ctx, http.MethodGet, containerPath(name, "logs"), q)
	if err != nil {
		return nil, err
	}
	if ct := hdr.Get("Content-Type"); strings.Contains(ct, "multiplexed") || (ct != "application/vnd.docker.raw-stream" && looksMultiplexed(body)) {
		return demuxDockerStream(body), nil
	}
	return body, nil
}

// looksMultiplexed: a container without a TTY sends 8-byte frame headers (stream, 0, 0, 0, size).
func looksMultiplexed(b []byte) bool {
	return len(b) >= 8 && (b[0] == 1 || b[0] == 2) && b[1] == 0 && b[2] == 0 && b[3] == 0
}

// demuxDockerStream joins the frames of Docker's multiplexed log stream.
func demuxDockerStream(b []byte) []byte {
	var out bytes.Buffer
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return out.Bytes()
}
