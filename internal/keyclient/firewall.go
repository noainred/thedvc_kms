package keyclient

import (
	"context"
	"time"
)

// Doors lists the addresses a node's firewall lets in, by door.
type Doors struct {
	Console  []string `json:"console"`
	Devices  []string `json:"devices"`
	Revision string   `json:"revision"`
}

// FirewallSync asks which addresses to let in, and says which list this
// node has in force (its revision, or "" for nobody) and whether it found
// its rules "changed" or "missing" and put them back.
func (c *Client) FirewallSync(ctx context.Context, applied, restored string) (Doors, error) {
	var out Doors
	err := c.post(ctx, "/v1/firewall/sync", map[string]string{"applied": applied, "restored": restored}, &out)
	return out, err
}

// Firewall is what the key node knows of one node's firewall.
type Firewall struct {
	Name     string     `json:"name"`
	Current  bool       `json:"current"` // the list of now is in force and the node is heard from
	Lost     bool       `json:"lost"`    // the node has not been heard from for a while
	Seen     *time.Time `json:"seen"`
	Applied  *time.Time `json:"applied"`
	Restored *time.Time `json:"restored"`
	Console  []string   `json:"console"` // what the node has in force
	Devices  []string   `json:"devices"`
}
