// Package mock builds the made-up inventory of the mock environment:
// corporations, and for each one its virtual servers, virtualization
// hosts, physical servers and the other equipment around them.
//
// Nothing here is real. Names end in the reserved domain "mock.example",
// addresses come from 10.0.0.0/8, and the inventory holds no secret: the
// passwords and keys of these accounts are made when the mock environment
// is filled, from the system's random source, and go straight into the
// key node's vault.
//
// The inventory depends on nothing but the Spec, so the same Spec always
// gives the same devices.
package mock

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Device classes.
const (
	ClassVM          = "vm"            // virtual server
	ClassVHost       = "vhost"         // virtualization host
	ClassPhysical    = "physical"      // physical server
	ClassStorage     = "storage"       // storage array
	ClassSANSwitch   = "san-switch"    // SAN switch
	ClassNetSwitch   = "net-switch"    // network switch
	ClassFirewall    = "firewall"      // firewall
	ClassLoadBalance = "load-balancer" // L4 switch
	ClassBackup      = "backup"        // backup appliance
	ClassVirtManager = "virt-manager"  // virtualization management server
	ClassNAS         = "nas"           // NAS
)

// Classes lists every class in the order the summary shows them.
var Classes = []string{
	ClassVM, ClassVHost, ClassPhysical,
	ClassStorage, ClassSANSwitch, ClassNetSwitch, ClassFirewall,
	ClassLoadBalance, ClassBackup, ClassVirtManager, ClassNAS,
}

// ClassLabel is the Korean name of a class.
func ClassLabel(class string) string {
	switch class {
	case ClassVM:
		return "가상화 서버"
	case ClassVHost:
		return "가상화 호스트"
	case ClassPhysical:
		return "물리 서버"
	case ClassStorage:
		return "스토리지"
	case ClassSANSwitch:
		return "SAN 스위치"
	case ClassNetSwitch:
		return "네트워크 스위치"
	case ClassFirewall:
		return "방화벽"
	case ClassLoadBalance:
		return "L4 스위치"
	case ClassBackup:
		return "백업 장비"
	case ClassVirtManager:
		return "가상화 관리 서버"
	case ClassNAS:
		return "NAS"
	}
	return class
}

// Kinds of account secrets, as the vault names them.
const (
	KindPassword = "password"
	KindSSHKey   = "ssh-key"
)

// Spec says how big the inventory is. Every count is per corporation.
type Spec struct {
	Corps    int `json:"corps"`
	VMs      int `json:"vms"`
	Hosts    int `json:"hosts"`
	Physical int `json:"physical"`
	// Other equipment.
	Storage      int `json:"storage"`
	SANSwitches  int `json:"san_switches"`
	NetSwitches  int `json:"net_switches"`
	Firewalls    int `json:"firewalls"`
	LoadBalances int `json:"load_balancers"`
	Backups      int `json:"backups"`
	VirtManagers int `json:"virt_managers"`
	NAS          int `json:"nas"`
}

// DefaultSpec is 40 corporations with 200 virtual servers, 20
// virtualization hosts and 100 physical servers each, and 52 pieces of
// other equipment per corporation.
func DefaultSpec() Spec {
	return Spec{
		Corps: 40, VMs: 200, Hosts: 20, Physical: 100,
		Storage: 6, SANSwitches: 8, NetSwitches: 24, Firewalls: 4,
		LoadBalances: 4, Backups: 2, VirtManagers: 2, NAS: 2,
	}
}

// Limits of a Spec. They follow from the width of the numbers in device
// names and addresses.
const (
	MaxCorps    = 99
	MaxVMs      = 2000
	MaxHosts    = 250
	MaxPhysical = 999
	MaxOther    = 250
)

// Check says whether the inventory of a Spec can be built.
func (s Spec) Check() error {
	if s.Corps < 1 || s.Corps > MaxCorps {
		return fmt.Errorf("mock: corporations must be between 1 and %d", MaxCorps)
	}
	if s.VMs < 0 || s.VMs > MaxVMs {
		return fmt.Errorf("mock: virtual servers per corporation must be between 0 and %d", MaxVMs)
	}
	if s.Hosts < 0 || s.Hosts > MaxHosts {
		return fmt.Errorf("mock: virtualization hosts per corporation must be between 0 and %d", MaxHosts)
	}
	if s.VMs > 0 && s.Hosts == 0 {
		return errors.New("mock: virtual servers need at least one virtualization host to run on")
	}
	if s.Physical < 0 || s.Physical > MaxPhysical {
		return fmt.Errorf("mock: physical servers per corporation must be between 0 and %d", MaxPhysical)
	}
	for _, n := range []int{s.Storage, s.SANSwitches, s.NetSwitches, s.Firewalls, s.LoadBalances, s.Backups, s.VirtManagers, s.NAS} {
		if n < 0 || n > MaxOther {
			return fmt.Errorf("mock: each kind of other equipment must be between 0 and %d per corporation", MaxOther)
		}
	}
	return nil
}

// Corp is one made-up corporation.
type Corp struct {
	Code    string `json:"code"`    // "c01"
	Name    string `json:"name"`    // "목업 법인 01"
	Site    string `json:"site"`    // where its machine room is said to be
	Domain  string `json:"domain"`  // "c01.mock.example"
	Network string `json:"network"` // "10.101.0.0/16"
}

// Account is one account on a device. Its secret is not part of the
// inventory.
type Account struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // KindPassword or KindSSHKey
	Use  string `json:"use"`  // what the account is for, in Korean
}

// Device is one managed device.
type Device struct {
	// Name is the name the vault knows the device by.
	Name     string    `json:"name"`
	Corp     string    `json:"corp"`
	Class    string    `json:"class"`
	System   string    `json:"system"` // operating system or kind of equipment
	Address  string    `json:"address"`
	Host     string    `json:"host,omitempty"` // for a virtual server: the host it runs on
	Accounts []Account `json:"accounts"`
}

// Inventory is everything the mock environment manages.
type Inventory struct {
	Spec    Spec     `json:"spec"`
	Corps   []Corp   `json:"corps"`
	Devices []Device `json:"devices"`
}

var sites = []string{"서울 1센터", "서울 2센터", "판교 센터", "대전 센터", "부산 센터"}

// Systems a server is said to run, picked in turn.
var (
	linuxSystems   = []string{"Rocky Linux 9", "RHEL 9", "Ubuntu Server 24.04", "RHEL 8"}
	windowsSystem  = "Windows Server 2022"
	hostSystems    = []string{"ESXi 8", "ESXi 8", "KVM (RHEL 9)"}
	storageSystems = []string{"통합 스토리지", "스케일아웃 NAS 스토리지", "올플래시 스토리지"}
)

// Build makes the inventory of a Spec.
func Build(spec Spec) (*Inventory, error) {
	if err := spec.Check(); err != nil {
		return nil, err
	}
	inv := &Inventory{Spec: spec}
	for c := 1; c <= spec.Corps; c++ {
		code := fmt.Sprintf("c%02d", c)
		// The second number of every address of a corporation: 101 for
		// the first one. MaxCorps keeps it below 256.
		net := 100 + c
		inv.Corps = append(inv.Corps, Corp{
			Code:    code,
			Name:    fmt.Sprintf("목업 법인 %02d", c),
			Site:    sites[(c-1)%len(sites)],
			Domain:  code + ".mock.example",
			Network: fmt.Sprintf("10.%d.0.0/16", net),
		})
		// addr gives the n-th address (from 1) of a block of the
		// corporation's network that starts at 10.net.third.0.
		addr := func(third, n int) string {
			return fmt.Sprintf("10.%d.%d.%d", net, third+n/250, 1+n%250)
		}
		add := func(d Device) {
			d.Corp = code
			inv.Devices = append(inv.Devices, d)
		}

		for i := 1; i <= spec.Hosts; i++ {
			add(Device{
				Name: fmt.Sprintf("%s-vh-%03d", code, i), Class: ClassVHost,
				System: hostSystems[(i-1)%len(hostSystems)], Address: addr(1, i),
				Accounts: []Account{{"root", KindPassword, "호스트 관리"}},
			})
		}
		for i := 1; i <= spec.VMs; i++ {
			d := Device{
				Name: fmt.Sprintf("%s-vm-%04d", code, i), Class: ClassVM, Address: addr(16, i),
				Host: fmt.Sprintf("%s-vh-%03d", code, 1+(i-1)%spec.Hosts),
			}
			if i%5 == 0 {
				d.System = windowsSystem
				d.Accounts = []Account{{"Administrator", KindPassword, "서버 관리"}}
			} else {
				d.System = linuxSystems[(i-1)%len(linuxSystems)]
				d.Accounts = []Account{{"root", KindPassword, "서버 관리"}}
				if i%4 == 1 {
					d.Accounts = append(d.Accounts, Account{"deploy", KindSSHKey, "배포용 SSH 키"})
				}
			}
			add(d)
		}
		for i := 1; i <= spec.Physical; i++ {
			d := Device{Name: fmt.Sprintf("%s-pm-%03d", code, i), Class: ClassPhysical, Address: addr(4, i)}
			if i%6 == 0 {
				d.System = windowsSystem
				d.Accounts = []Account{{"Administrator", KindPassword, "서버 관리"}}
			} else {
				d.System = linuxSystems[(i-1)%len(linuxSystems)]
				d.Accounts = []Account{{"root", KindPassword, "서버 관리"}}
			}
			d.Accounts = append(d.Accounts, Account{"bmc-admin", KindPassword, "원격 관리 보드"})
			add(d)
		}

		admin := Account{"admin", KindPassword, "장비 관리"}
		readonly := Account{"readonly", KindPassword, "점검용 읽기 전용"}
		for _, o := range []struct {
			n      int
			tag    string
			class  string
			third  int
			system func(i int) string
			accts  []Account
		}{
			{spec.Storage, "stg", ClassStorage, 8, func(i int) string { return storageSystems[(i-1)%len(storageSystems)] }, []Account{admin, readonly}},
			{spec.SANSwitches, "san", ClassSANSwitch, 9, func(int) string { return "SAN 스위치" }, []Account{admin, readonly}},
			{spec.NetSwitches, "sw", ClassNetSwitch, 10, func(i int) string {
				if i <= 2 {
					return "코어 스위치 (L3)"
				}
				return "액세스 스위치 (L2)"
			}, []Account{admin}},
			{spec.Firewalls, "fw", ClassFirewall, 11, func(int) string { return "방화벽" }, []Account{admin}},
			{spec.LoadBalances, "lb", ClassLoadBalance, 12, func(int) string { return "L4 스위치" }, []Account{admin}},
			{spec.Backups, "bkp", ClassBackup, 13, func(int) string { return "백업 장비" }, []Account{admin}},
			{spec.VirtManagers, "vmgr", ClassVirtManager, 14, func(int) string { return "가상화 관리 서버" }, []Account{{"administrator", KindPassword, "가상화 관리"}}},
			{spec.NAS, "nas", ClassNAS, 15, func(int) string { return "NAS" }, []Account{admin}},
		} {
			for i := 1; i <= o.n; i++ {
				add(Device{
					Name: fmt.Sprintf("%s-%s-%03d", code, o.tag, i), Class: o.class,
					System: o.system(i), Address: addr(o.third, i),
					Accounts: append([]Account(nil), o.accts...),
				})
			}
		}
	}
	sort.SliceStable(inv.Devices, func(i, j int) bool { return inv.Devices[i].Name < inv.Devices[j].Name })
	return inv, nil
}

// Accounts is the number of device accounts, which is the number of
// secrets the vault holds for the inventory.
func (inv *Inventory) Accounts() int {
	n := 0
	for i := range inv.Devices {
		n += len(inv.Devices[i].Accounts)
	}
	return n
}

// Count is the number of devices and accounts of one group.
type Count struct {
	Devices  int `json:"devices"`
	Accounts int `json:"accounts"`
}

// ByClass counts the devices of one corporation by class; corp "" counts
// every corporation.
func (inv *Inventory) ByClass(corp string) map[string]Count {
	out := map[string]Count{}
	for i := range inv.Devices {
		d := &inv.Devices[i]
		if corp != "" && d.Corp != corp {
			continue
		}
		c := out[d.Class]
		c.Devices++
		c.Accounts += len(d.Accounts)
		out[d.Class] = c
	}
	return out
}

// Corp returns the corporation with the given code.
func (inv *Inventory) Corp(code string) (Corp, bool) {
	for _, c := range inv.Corps {
		if c.Code == code {
			return c, true
		}
	}
	return Corp{}, false
}

// WriteCSV writes one line per device account.
func (inv *Inventory) WriteCSV(w io.Writer) error {
	names := map[string]string{}
	for _, c := range inv.Corps {
		names[c.Code] = c.Name
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"법인 코드", "법인", "종류", "장비", "시스템", "주소", "가상화 호스트", "계정", "값의 종류", "계정 용도"}); err != nil {
		return err
	}
	for i := range inv.Devices {
		d := &inv.Devices[i]
		for _, a := range d.Accounts {
			if err := cw.Write([]string{d.Corp, names[d.Corp], ClassLabel(d.Class), d.Name, d.System, d.Address, d.Host, a.Name, a.Kind, a.Use}); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// Summary writes the table of devices per class, with the total of every
// corporation next to the figure of a single one.
func (inv *Inventory) Summary(w io.Writer) {
	total := inv.ByClass("")
	rows := [][]string{{"종류", "법인당", "전체 장비", "전체 계정"}}
	devices, accounts := 0, 0
	for _, class := range Classes {
		c, ok := total[class]
		if !ok {
			continue
		}
		rows = append(rows, []string{ClassLabel(class), group(c.Devices / len(inv.Corps)), group(c.Devices), group(c.Accounts)})
		devices += c.Devices
		accounts += c.Accounts
	}
	rows = append(rows, []string{"합계", group(devices / len(inv.Corps)), group(devices), group(accounts)})
	WriteTable(w, "  ", rows, 1, 2, 3)
}

// width is the number of terminal columns a string takes: a Hangul
// syllable or another wide character takes two.
func width(s string) int {
	w := 0
	for _, r := range s {
		if r >= 0x1100 {
			w += 2
		} else {
			w++
		}
	}
	return w
}

// WriteTable writes rows as aligned columns, two spaces apart, each line
// after indent. The columns listed in right are aligned to the right.
// Unlike text/tabwriter it counts a Hangul syllable as two columns.
func WriteTable(w io.Writer, indent string, rows [][]string, right ...int) {
	var widths []int
	for _, row := range rows {
		for i, cell := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], width(cell))
		}
	}
	isRight := map[int]bool{}
	for _, i := range right {
		isRight[i] = true
	}
	for _, row := range rows {
		line := indent
		for i, cell := range row {
			fill := strings.Repeat(" ", widths[i]-width(cell))
			switch {
			case isRight[i]:
				line += fill + cell
			case i == len(row)-1:
				line += cell
			default:
				line += cell + fill
			}
			if i < len(row)-1 {
				line += "  "
			}
		}
		fmt.Fprintln(w, line)
	}
}

// group writes a number with thousands separators.
func group(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
