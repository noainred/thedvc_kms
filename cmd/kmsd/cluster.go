package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/cluster"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// clusterCtl is the part of a key node that makes it one of several.
type clusterCtl struct {
	k      *keyNode
	node   atomic.Pointer[cluster.Node]
	turn   chan *turning
	events chan cluster.Event
	conf   string
}

// turning is what has to be done between being by itself and being one of
// several, while nothing else happens.
type turning struct {
	do    func() error
	done  chan struct{} // closed once it was, and
	err   error         // what came of it
	begun chan struct{} // the key node answers again
}

func newClusterCtl(k *keyNode) *clusterCtl {
	return &clusterCtl{k: k, turn: make(chan *turning), events: make(chan cluster.Event, 256), conf: confPrint(k.cfg)}
}

// confPrint stands for the part of the configuration that has to be the
// same on all key nodes: what is different there would change with the
// leader.
func confPrint(cfg *Config) string {
	c := *cfg
	c.DataDir, c.AuditDir, c.AdminSocket, c.Listen, c.Cluster = "", "", "", "", nil
	c.TLS.Names, c.TLS.Cert, c.TLS.Key = nil, "", ""
	if c.Backup != nil {
		b := *c.Backup
		b.Dir = ""
		c.Backup = &b
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:6])
}

func (c *clusterCtl) config() cluster.Config {
	k := c.k
	return cluster.Config{Name: k.cfg.Cluster.Name, Address: k.cfg.Cluster.Address, Listen: k.cfg.Cluster.Listen, Dir: k.cfg.DataDir, Store: k.store, Audit: k.audit, Logf: log.Printf,
		Local: func() cluster.Local {
			st := k.core.Status()
			return cluster.Local{Initialized: st.Initialized, Sealed: st.Sealed, Version: version, Conf: c.conf}
		}}
}

const anewLeader = "another key node may have led in the meantime"

// run takes part in the cluster until ctx is done.
func (c *clusterCtl) run(ctx context.Context) error {
	k := c.k
	k.core.Follow()
	changed := make(chan struct{}, 1)
	cfg := c.config()
	cfg.Changed = func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	cfg.Lead = func(ctx context.Context, _ cluster.Leading) error {
		if err := k.core.Lead(); err != nil {
			return err
		}
		err := k.work(ctx, anewLeader)
		if k.ctx.Err() == nil {
			k.core.Follow()
			if err := c.follow(); err != nil {
				return err
			}
		}
		return err
	}
	cfg.Tell = c.event
	// A record of the end is possible only as long as the others are there.
	cfg.Last = func() { k.core.Seal(kms.System) }
	node, err := cluster.Open(cfg)
	if err != nil {
		return err
	}
	c.node.Store(node)
	defer c.node.Store(nil)
	quit := make(chan struct{})
	refreshed := make(chan struct{})
	go func() {
		defer close(refreshed)
		for {
			// Once at the beginning too: the store may have been replaced.
			if err := k.core.Refresh(); err != nil {
				log.Printf("reading again what the leader changed: %v", err)
			}
			select {
			case <-changed:
			case <-quit:
				return
			}
		}
	}()
	defer func() { close(quit); <-refreshed }()
	if err := c.follow(); err != nil {
		log.Print(err)
	}
	log.Printf("cluster: this key node is %s; the others reach it at %s", cfg.Name, cfg.Address)
	k.up()
	go func() {
		// What a member that follows has to clean up is its own.
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := k.store.Scrub(); err != nil {
					log.Printf("what was removed is still in the store's file, encrypted: %v", err)
				}
			case <-quit:
				return
			}
		}
	}()
	if k.torn != "" {
		go c.recovered(quit)
	}
	node.Run(ctx)
	k.store.SetReplicator(nil)
	k.audit.SetReplicator(nil)
	return nil
}

// recovered puts it on record that the last line of the audit log was not
// complete when this key node started. It has to wait until one leads.
func (c *clusterCtl) recovered(quit <-chan struct{}) {
	for {
		if _, err := c.k.audit.Append(audit.Recovered(c.k.torn)); err == nil {
			return
		}
		select {
		case <-time.After(5 * time.Second):
		case <-quit:
			return
		}
	}
}

// event keeps something for tell. It does not wait.
func (c *clusterCtl) event(e cluster.Event) {
	select {
	case c.events <- e:
	default:
		log.Printf("cluster: too much happens at once; nobody is mailed that %s is %q", e.Node, e.What)
	}
}

// follow makes the local admin socket answer as that of a key node that
// does not lead.
func (c *clusterCtl) follow() error {
	srv, err := c.k.newServer()
	if err != nil {
		return err
	}
	c.k.answers(srv.FollowerHandler(func() string {
		n := c.node.Load()
		if n == nil {
			return ""
		}
		m, ok := n.Leader()
		if !ok || m.Name == c.k.cfg.Cluster.Name {
			return ""
		}
		return m.Name
	}))
	return nil
}

// tell mails what happens to the key nodes, until stop is called. What
// happens while the key node is sealed waits.
func (c *clusterCtl) tell(dir *account.Directory) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			var e cluster.Event
			select {
			case e = <-c.events:
			case <-quit:
				return
			}
			if dir == nil {
				continue // the cluster has logged it
			}
			for {
				err := dir.ClusterEvent(kms.System, account.ClusterNotice{What: e.What, Node: e.Node, Before: before(e), Reason: why(e), At: e.At, Since: e.Since})
				if err == nil {
					break
				}
				if !errors.Is(err, kms.ErrSealed) || time.Since(e.At) > 24*time.Hour {
					log.Printf("cluster: mailing that %s is %q: %v", e.Node, e.What, err)
					break
				}
				select {
				case <-time.After(5 * time.Second):
				case <-quit:
					select {
					case c.events <- e: // for the next time this one leads
					default:
					}
					return
				}
			}
		}
	}()
	return func() { close(quit); <-done }
}

func before(e cluster.Event) string {
	if e.What == cluster.EventLeader {
		return e.Reason
	}
	return ""
}

// why is what was typed as the reason of a promotion.
func why(e cluster.Event) string {
	if e.What == account.ClusterPromoted {
		return e.Reason
	}
	return ""
}

// View is api.Cluster's.
func (c *clusterCtl) View(ctx context.Context) (cluster.View, bool) {
	n := c.node.Load()
	if n == nil {
		return cluster.View{Name: c.k.cfg.Cluster.Name}, false
	}
	return n.View(ctx), true
}

// between stops what the key node does, has do done, and lets it go on as
// what it is then.
func (c *clusterCtl) between(ctx context.Context, do func() error) error {
	t := &turning{do: do, done: make(chan struct{})}
	select {
	case c.turn <- t:
		<-t.done
		select {
		case <-t.begun:
		case <-time.After(10 * time.Second):
		case <-c.k.ctx.Done():
		}
		return t.err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.k.ctx.Done():
		return errors.New("the key node is stopping")
	}
}

func detail(reason, by string, more ...string) map[string]string {
	d := map[string]string{}
	for i := 0; i < len(more); i += 2 {
		d[more[i]] = more[i+1]
	}
	if reason != "" {
		d["reason"] = reason
	}
	if by != "" {
		d["approver"] = by
	}
	return d
}

// recorded does something after it was recorded, and records it if it did
// not come about.
func (c *clusterCtl) recorded(a kms.Actor, action, target string, d map[string]string, do func() error) error {
	if err := c.k.core.Report(a, action, target, d, nil); err != nil {
		return err
	}
	if err := do(); err != nil {
		c.k.audit.Append(audit.Event{Actor: a.Name, Source: a.Source, Action: storage.Undone(action, err), Target: target, Outcome: audit.OutcomeError, Detail: map[string]string{"error": err.Error()}})
		return err
	}
	return nil
}

// Begin makes this key node the first of a cluster.
func (c *clusterCtl) Begin(ctx context.Context, a kms.Actor, reason, by string) error {
	name := c.k.cfg.Cluster.Name
	return c.between(ctx, func() error {
		return c.recorded(a, "cluster.begin", name, detail(reason, by, "address", c.k.cfg.Cluster.Address), func() error { return cluster.Begin(c.config()) })
	})
}

// Invite returns a code for one more key node.
func (c *clusterCtl) Invite(a kms.Actor, standby bool, reason, by string) (code string, until time.Time, err error) {
	n := c.node.Load()
	if n == nil {
		return "", until, cluster.ErrNone
	}
	kind := "member"
	if standby {
		kind = "standby"
	}
	err = c.recorded(a, "cluster.invite", c.k.cfg.Cluster.Name, detail(reason, by, "kind", kind), func() error {
		var j identity.JoinCode
		j, until, err = n.Invite(standby)
		code = j.String()
		return err
	})
	return code, until, err
}

// Join makes this key node one of a cluster that is there. What it has is
// replaced by what that has.
func (c *clusterCtl) Join(ctx context.Context, _ kms.Actor, leader, text string, discard bool) error {
	code, err := identity.ParseJoinCode(text)
	if err != nil {
		return fmt.Errorf("%w: %v", kms.ErrInvalid, err)
	}
	if n := c.node.Load(); n != nil {
		if !discard {
			return fmt.Errorf("%w: this key node is in a cluster already", kms.ErrInvalid)
		}
		if v := n.View(ctx); n.IsLeader() && len(v.Members) > 1 {
			return fmt.Errorf("%w: this key node leads others; hand the lead over first, and have this one taken out there", kms.ErrInvalid)
		}
	}
	if c.k.core.Status().Initialized && !discard {
		return fmt.Errorf("%w: this key node has keys of its own; they would be replaced by those of the cluster", kms.ErrInvalid)
	}
	return c.between(ctx, func() error {
		ctx, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		_, err := cluster.Join(ctx, c.config(), leader, code, discard)
		if err == nil {
			// Its keys go with the store they belong to.
			c.k.core.Seal(kms.System)
			return nil
		}
		if !errors.Is(err, cluster.ErrInvalid) {
			// What went wrong between the two is for whoever sits here.
			err = fmt.Errorf("%w: %v", cluster.ErrInvalid, err)
		}
		return err
	})
}

// Promote makes this key node go on alone. numbers are those of the key
// shares whose holders want it.
func (c *clusterCtl) Promote(ctx context.Context, a kms.Actor, reason, numbers string) error {
	n := c.node.Load()
	if n == nil {
		return cluster.ErrNone
	}
	if err := n.Halted(); err != nil {
		return fmt.Errorf("%w: what this key node holds is not certain: %v", kms.ErrInvalid, err)
	}
	v := n.View(ctx)
	if v.Removed {
		return fmt.Errorf("%w: this key node was taken out of the cluster; what it holds is old", kms.ErrInvalid)
	}
	if to, ok := n.Leader(); ok {
		return fmt.Errorf("%w: %s leads; there is no need", kms.ErrInvalid, to.Name)
	}
	// Two that both take themselves for the original would be worse than
	// none.
	if list := n.Alive(ctx); len(list) > 0 {
		return fmt.Errorf("%w: %s can be reached. If enough of them are there one will lead by itself; if not, choose the one that has the most, stop the others and do it there", kms.ErrInvalid, strings.Join(list, ", "))
	}
	name := c.k.cfg.Cluster.Name
	d := detail(reason, "", "shares", numbers)
	var gone []string
	for _, m := range v.Members {
		if m.Name != name {
			gone = append(gone, m.Name)
		}
	}
	d["instead_of"] = strings.Join(gone, ",")
	return c.between(ctx, func() error {
		err := cluster.Promote(c.config(), audit.Event{Actor: a.Name, Source: a.Source, Action: "cluster.promote", Target: name, Outcome: audit.OutcomeOK, Detail: d})
		if err == nil {
			c.event(cluster.Event{What: account.ClusterPromoted, Node: name, Reason: reason, At: time.Now().UTC()})
		}
		return err
	})
}

// Remove takes one out.
func (c *clusterCtl) Remove(a kms.Actor, name, reason, by string) error {
	n := c.node.Load()
	if n == nil {
		return cluster.ErrNone
	}
	return c.recorded(a, "cluster.remove", name, detail(reason, by), func() error { return n.Remove(name) })
}

// HandOver gives the lead to another one.
func (c *clusterCtl) HandOver(a kms.Actor, to string) (name string, err error) {
	n := c.node.Load()
	if n == nil {
		return "", cluster.ErrNone
	}
	return name, c.recorded(a, "cluster.hand-over", to, nil, func() error { name, err = n.HandOver(to); return err })
}
