package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// The console does not take it for granted that a firewall is in front
// of it. It asks the service that keeps the rules, over a local socket,
// whether the port it serves is the one that is kept, and for every new
// connection whether that address is let in. No answer is a no. So a
// console that was given another port and started again on its own serves
// nobody, and rules that somebody took away let nobody in while they are
// being put back.
//
// The question names one address and gets a yes or a no: the console
// does not get the list, and there is nothing it can change.

const doorPath = "/v1/door"

type doorAnswer struct {
	Kept     bool `json:"kept"`
	Admitted bool `json:"admitted"`
}

// Handler answers the console's questions. It is served on the local
// socket and nowhere else.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+doorPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		port, err := strconv.ParseUint(q.Get("port"), 10, 16)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var from netip.Addr
		if s := q.Get("from"); s != "" {
			if from, err = netip.ParseAddr(s); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
		}
		var out doorAnswer
		out.Kept, out.Admitted = a.Admits(uint16(port), from)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	return mux
}

// Door asks the firewall service about one port.
type Door struct {
	port uint16
	http *http.Client
}

// DoorAt returns what asks at a local socket about a port.
func DoorAt(socket string, port uint16) *Door {
	return &Door{port: port, http: &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socket)
			},
			MaxConnsPerHost:     16,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		},
	}}
}

// The two ways to be turned away. Neither says which address it was.
var (
	ErrNotKept     = errors.New("the firewall service does not keep this port")
	ErrNotAdmitted = errors.New("the address is not on the firewall's list")
)

// Kept returns nil if the firewall service keeps the port.
func (d *Door) Kept(ctx context.Context) error {
	got, err := d.ask(ctx, netip.Addr{})
	if err == nil && !got.Kept {
		err = ErrNotKept
	}
	return err
}

// Admit returns nil if the firewall service keeps the port and lets the
// address in.
func (d *Door) Admit(ctx context.Context, from netip.Addr) error {
	got, err := d.ask(ctx, from)
	switch {
	case err != nil:
		return err
	case !got.Kept:
		return ErrNotKept
	case !got.Admitted:
		return ErrNotAdmitted
	}
	return nil
}

func (d *Door) ask(ctx context.Context, from netip.Addr) (doorAnswer, error) {
	q := url.Values{"port": {strconv.Itoa(int(d.port))}}
	if from.IsValid() {
		q.Set("from", from.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://firewall"+doorPath+"?"+q.Encode(), nil)
	if err != nil {
		return doorAnswer{}, err
	}
	res, err := d.http.Do(req)
	if err != nil {
		return doorAnswer{}, errors.New("the firewall service does not answer")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return doorAnswer{}, fmt.Errorf("the firewall service answered %d", res.StatusCode)
	}
	var got doorAnswer
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<10)).Decode(&got); err != nil {
		return doorAnswer{}, errors.New("the firewall service's answer could not be read")
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10)) // so that the connection serves again
	return got, nil
}
