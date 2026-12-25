package keyclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// Of several key nodes that work as one only the one that leads takes
// connections for the key API. Which one that is can change at any moment,
// and it is not for this node to know: it knocks at all of them, and the
// one that answers and shows the certificate for its name is the one.
//
// A request goes to another key node only if there was no connection for
// it. Once it was sent, whether it was carried out is not known, and it is
// not sent again.
type doors struct {
	list []door
	last atomic.Int32 // the one that answered last
}

type door struct {
	addr string
	tls  *tls.Config
}

// How long one key node has before the next is tried as well, and how long
// each has in all. Assumed values.
const (
	nextDoor = 500 * time.Millisecond
	oneDoor  = 5 * time.Second
)

// dial returns a connection to the key node that leads.
func (d *doors) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	ctx, stop := context.WithTimeout(ctx, oneDoor+time.Duration(len(d.list)-1)*nextDoor)
	defer stop()
	type answer struct {
		conn net.Conn
		err  error
		i    int
	}
	answers := make(chan answer, len(d.list))
	first, begun, ended := int(d.last.Load()), 0, 0
	begin := func() {
		i := (first + begun) % len(d.list)
		begun++
		go func() {
			conn, err := d.list[i].dial(ctx)
			answers <- answer{conn, err, i}
		}()
	}
	begin()
	t := time.NewTicker(nextDoor)
	defer t.Stop()
	var errs []error
	for ended < len(d.list) {
		select {
		case <-t.C:
			if begun < len(d.list) {
				begin()
			}
		case a := <-answers:
			ended++
			if a.err == nil {
				d.last.Store(int32(a.i))
				go func() {
					for ; ended < begun; ended++ {
						if late := <-answers; late.conn != nil {
							late.conn.Close()
						}
					}
				}()
				return a.conn, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", d.list[a.i].addr, a.err))
			if begun < len(d.list) {
				begin()
				t.Reset(nextDoor)
			}
		}
	}
	return nil, errors.Join(errs...)
}

func (d door) dial(ctx context.Context) (net.Conn, error) {
	ctx, stop := context.WithTimeout(ctx, oneDoor)
	defer stop()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, d.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}
