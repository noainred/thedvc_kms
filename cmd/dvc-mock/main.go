// Command dvc-mock makes a mock environment of the DVC Gate KMS: a real
// key node, installed by the real installer from a release signed with
// the real signing code, whose vault holds made-up accounts of made-up
// devices: 40 corporations with 200 virtual servers, 20 virtualization
// hosts and 100 physical servers each, and the equipment around them.
//
//	dvc-mock up         make the environment and fill the vault
//	dvc-mock tour       run every feature built so far, one after another
//	dvc-mock status     show the environment and the devices per corporation
//	dvc-mock ls         list vault entries       -corp c07 -class vhost
//	dvc-mock get        read one secret          DEVICE ACCOUNT
//	dvc-mock api        send one request         METHOD PATH [JSON]
//	dvc-mock unseal     unseal with the stored shares
//	dvc-mock start      start the key node again (it comes up sealed)
//	dvc-mock stop       stop the key node
//	dvc-mock down       stop the key node; -purge also removes the environment
//	dvc-mock inventory  print the inventory as CSV, without an environment
//
// It is for showing and trying the product, never for running it: the
// environment keeps every key share and the signing key's password on
// disk, which the product itself never does. It is not part of a release.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/mock"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "dvc-mock:", err)
		}
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `사용법: dvc-mock <명령> [옵션]

  up         목업 환경을 만들고 금고를 채움
               -corps 40 -vms 200 -hosts 20 -physical 100   법인 수와 법인당 서버 수
               -small                                       빨리 해 볼 작은 구성 (법인 2개)
               -listen 127.0.0.1:8200                       키 API 주소 (이 컴퓨터 안의 주소만)
               -src DIR                                     소스 디렉터리 (기본: 지금 있는 저장소)
  tour       지금까지 만든 기능을 차례로 실행
  status     환경 상태와 법인별 장비 수
  ls         금고 목록                    -corp c07 -class vhost
  get        값 하나 꺼내기               -reason 사유  장비 계정
  api        요청 하나 보내기             -as gate-kr-01|monitor|unlisted-node|admin  METHOD PATH [JSON]
  unseal     저장해 둔 키 조각으로 봉인 해제
  start      키 노드를 다시 시작 (봉인된 채로 올라옴)
  stop       키 노드 멈추기
  down       키 노드 멈추기. -purge 를 붙이면 환경 디렉터리까지 삭제
  inventory  환경 없이 장비 목록만 CSV로 출력   (up 과 같은 구성 옵션)

  -dir DIR   목업 환경 디렉터리 (기본 ./`+defaultDir+`)

목업 환경은 시연과 시험용입니다. 키 조각과 서명 키 비밀번호를 디스크에 두므로
실제 운영에 쓰면 안 됩니다.
`)
}

// specFlags adds the flags that size the inventory.
func specFlags(fs *flag.FlagSet) func() mock.Spec {
	def := mock.DefaultSpec()
	corps := fs.Int("corps", def.Corps, "")
	vms := fs.Int("vms", def.VMs, "")
	hosts := fs.Int("hosts", def.Hosts, "")
	physical := fs.Int("physical", def.Physical, "")
	small := fs.Bool("small", false, "")
	return func() mock.Spec {
		s := def
		if *small {
			s = mock.Spec{
				Corps: 2, VMs: 10, Hosts: 2, Physical: 5,
				Storage: 2, SANSwitches: 2, NetSwitches: 3, Firewalls: 1,
				LoadBalances: 1, Backups: 1, VirtManagers: 1, NAS: 1,
			}
		}
		// A count given on the command line wins over the preset.
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "corps":
				s.Corps = *corps
			case "vms":
				s.VMs = *vms
			case "hosts":
				s.Hosts = *hosts
			case "physical":
				s.Physical = *physical
			}
		})
		return s
	}
}

func run(args []string, w io.Writer) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("명령이 없습니다")
	}
	cmd := args[0]
	fs := flag.NewFlagSet("dvc-mock "+cmd, flag.ContinueOnError)
	fs.Usage = func() { usage(os.Stderr) }
	dir := fs.String("dir", defaultDir, "")
	parse := func() error { return fs.Parse(args[1:]) }
	noArgs := func() error {
		if fs.NArg() != 0 {
			return fmt.Errorf("알 수 없는 인자 %q", fs.Arg(0))
		}
		return nil
	}
	// open parses the flags and opens the environment.
	open := func(wantArgs bool) (*env, error) {
		if err := parse(); err != nil {
			return nil, err
		}
		if !wantArgs {
			if err := noArgs(); err != nil {
				return nil, err
			}
		}
		if err := supported(); err != nil {
			return nil, err
		}
		return openEnv(*dir)
	}

	switch cmd {
	case "help", "-h", "--help":
		usage(w)
		return nil

	case "up":
		spec := specFlags(fs)
		listen := fs.String("listen", defaultListen, "")
		src := fs.String("src", "", "")
		if err := parse(); err != nil {
			return err
		}
		if err := noArgs(); err != nil {
			return err
		}
		return up(upOptions{Dir: *dir, Spec: spec(), Listen: *listen, Source: *src}, w)

	case "inventory":
		spec := specFlags(fs)
		if err := parse(); err != nil {
			return err
		}
		if err := noArgs(); err != nil {
			return err
		}
		inv, err := mock.Build(spec())
		if err != nil {
			return err
		}
		return inv.WriteCSV(w)

	case "tour":
		e, err := open(false)
		if err != nil {
			return err
		}
		return tour(e, w)

	case "status":
		e, err := open(false)
		if err != nil {
			return err
		}
		return cmdStatus(e, w)

	case "ls":
		corp := fs.String("corp", "", "")
		class := fs.String("class", "", "")
		e, err := open(false)
		if err != nil {
			return err
		}
		return cmdList(e, w, *corp, *class)

	case "get":
		reason := fs.String("reason", "", "")
		e, err := open(true)
		if err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return errors.New("사용법: dvc-mock get [-reason 사유] 장비 계정")
		}
		return cmdGet(e, w, fs.Arg(0), fs.Arg(1), *reason)

	case "api":
		as := fs.String("as", gateName, "")
		e, err := open(true)
		if err != nil {
			return err
		}
		if fs.NArg() < 2 || fs.NArg() > 3 {
			return errors.New("사용법: dvc-mock api [-as 호출자] METHOD PATH [JSON]")
		}
		return cmdAPI(e, w, *as, fs.Args())

	case "unseal":
		e, err := open(false)
		if err != nil {
			return err
		}
		st, err := e.unseal()
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "키 노드가 열려 있습니다 (버전 %s, 키 조각 %d개 중 %d개).\n", st.Version, st.Shares, st.Threshold)
		return nil

	case "start":
		e, err := open(false)
		if err != nil {
			return err
		}
		if err := e.startNode(); err != nil {
			return err
		}
		st, err := e.waitForNode(10 * time.Second)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "키 노드 %s 이(가) 올라왔습니다. 봉인돼 있습니다: \"dvc-mock unseal -dir %s\"\n", st.Version, e.Dir)
		return nil

	case "stop":
		e, err := open(false)
		if err != nil {
			return err
		}
		if err := e.stopNode(); err != nil {
			return err
		}
		fmt.Fprintln(w, "키 노드를 멈췄습니다.")
		return nil

	case "restart-kmsd":
		// What the installer runs as its restart command. It returns as
		// soon as the new key node is started; the installer itself waits
		// for it to answer with the right version.
		e, err := open(false)
		if err != nil {
			return err
		}
		if err := e.stopNode(); err != nil {
			return err
		}
		return e.startNode()

	case "down":
		purge := fs.Bool("purge", false, "")
		e, err := open(false)
		if err != nil {
			return err
		}
		if err := e.stopNode(); err != nil {
			return err
		}
		fmt.Fprintln(w, "키 노드를 멈췄습니다.")
		if !*purge {
			fmt.Fprintf(w, "환경은 %s 에 그대로 있습니다. 다시 띄우려면 \"dvc-mock start\" 다음 \"dvc-mock unseal\".\n", e.Dir)
			return nil
		}
		// openEnv saw the marker file, so this is a directory dvc-mock
		// made and nothing else.
		if err := os.RemoveAll(e.Dir); err != nil {
			return err
		}
		fmt.Fprintf(w, "%s 을(를) 지웠습니다.\n", e.Dir)
		return nil
	}
	usage(os.Stderr)
	return fmt.Errorf("모르는 명령 %q", cmd)
}

func yesNo(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func cmdStatus(e *env, w io.Writer) error {
	inv, err := e.inventory()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "목업 환경   %s (만든 때 %s)\n", e.Dir, e.Meta.Created.Local().Format("2006-01-02 15:04"))
	pid, running := e.nodePID()
	if !running {
		fmt.Fprintf(w, "키 노드     멈춰 있음 · \"dvc-mock start -dir %s\"\n", e.Dir)
	} else {
		st, err := e.status()
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "키 노드     실행 중 (pid %d) · 버전 %s · 리전 %s · %s\n", pid, st.Version, st.Region,
			yesNo(st.Sealed, fmt.Sprintf("봉인됨 (조각 %d/%d)", st.Progress, st.Threshold), "봉인 해제됨"))
		fmt.Fprintf(w, "키 API      https://%s · 관리 소켓 %s\n", e.Meta.Listen, e.adminSocket())
		if vault, err := e.listVault(); err == nil {
			match := "장비 목록과 일치"
			if err := compareVault(inv, vault); err != nil {
				match = "장비 목록과 다름: " + err.Error()
			}
			fmt.Fprintf(w, "금고        %s건 · %s\n", group(len(vault)), match)
		}
	}
	if out, err := e.upgrade("status"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "installed") || strings.HasPrefix(line, "kept") {
				f := strings.Fields(line)
				fmt.Fprintf(w, "%s  %s\n", yesNo(f[0] == "installed", "설치 버전 ", "보관 버전 "), strings.Join(f[1:], " "))
			}
		}
	}
	fmt.Fprintf(w, "\n장비 목록 · 법인 %d개\n", len(inv.Corps))
	inv.Summary(w)

	fmt.Fprintf(w, "\n법인별\n")
	rows := [][]string{{"코드", "법인", "위치", "네트워크", "가상화 서버", "가상화 호스트", "물리 서버", "기타", "계정"}}
	for _, c := range inv.Corps {
		by := inv.ByClass(c.Code)
		other, accounts := 0, 0
		for class, n := range by {
			accounts += n.Accounts
			if class != mock.ClassVM && class != mock.ClassVHost && class != mock.ClassPhysical {
				other += n.Devices
			}
		}
		rows = append(rows, []string{c.Code, c.Name, c.Site, c.Network,
			group(by[mock.ClassVM].Devices), group(by[mock.ClassVHost].Devices), group(by[mock.ClassPhysical].Devices), group(other), group(accounts)})
	}
	mock.WriteTable(w, "  ", rows, 4, 5, 6, 7, 8)
	return nil
}

func cmdList(e *env, w io.Writer, corp, class string) error {
	inv, err := e.inventory()
	if err != nil {
		return err
	}
	if corp != "" {
		if _, ok := inv.Corp(corp); !ok {
			return fmt.Errorf("법인 코드 %q 은(는) 없습니다 (c01 부터 c%02d)", corp, len(inv.Corps))
		}
	}
	if class != "" {
		known := false
		for _, c := range mock.Classes {
			known = known || c == class
		}
		if !known {
			return fmt.Errorf("종류 %q 은(는) 없습니다. 쓸 수 있는 값: %s", class, strings.Join(mock.Classes, ", "))
		}
	}
	vault, err := e.listVault()
	if err != nil {
		return err
	}
	type entry struct {
		version int
		updated time.Time
	}
	stored := map[string]entry{}
	for _, s := range vault {
		stored[s.Device+"/"+s.Account] = entry{s.Version, s.Updated}
	}
	rows := [][]string{{"장비", "종류", "시스템", "주소", "계정", "값", "금고 버전", "바뀐 때"}}
	for i := range inv.Devices {
		d := &inv.Devices[i]
		if (corp != "" && d.Corp != corp) || (class != "" && d.Class != class) {
			continue
		}
		for _, a := range d.Accounts {
			s, ok := stored[d.Name+"/"+a.Name]
			ver, when := "없음", ""
			if ok {
				ver, when = fmt.Sprintf("v%d", s.version), s.updated.Local().Format("01-02 15:04")
			}
			rows = append(rows, []string{d.Name, mock.ClassLabel(d.Class), d.System, d.Address, a.Name, a.Kind, ver, when})
		}
	}
	mock.WriteTable(w, "", rows)
	n := len(rows) - 1
	fmt.Fprintf(w, "\n%s건\n", group(n))
	return nil
}

func cmdGet(e *env, w io.Writer, device, account, reason string) error {
	gate, err := e.as(gateName)
	if err != nil {
		return err
	}
	path := vaultPath(device, account)
	if reason != "" {
		path += "?reason=" + queryEscape(reason)
	}
	var out getOut
	if err := gate.call("GET", path, nil, &out); err != nil {
		return err
	}
	fmt.Fprintf(w, "%s/%s · %s · v%d · 리전 %s · (지어낸 값)\n", out.Info.Device, out.Info.Account, out.Info.Kind, out.Info.Version, out.Info.Region)
	fmt.Fprintln(w, strings.TrimRight(string(out.Value), "\n"))
	return nil
}

func cmdAPI(e *env, w io.Writer, as string, args []string) error {
	var c *caller
	if as == "admin" {
		c = e.admin()
	} else {
		var err error
		if c, err = e.as(as); err != nil {
			return err
		}
	}
	var in any
	if len(args) == 3 {
		if err := json.Unmarshal([]byte(args[2]), &in); err != nil {
			return fmt.Errorf("JSON 이 아닙니다: %w", err)
		}
	}
	if !strings.HasPrefix(args[1], "/") {
		return errors.New("PATH 는 /v1/... 로 시작해야 합니다")
	}
	var raw []byte
	if err := c.call(strings.ToUpper(args[0]), args[1], in, &raw); err != nil {
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		raw = pretty.Bytes()
	}
	fmt.Fprintln(w, strings.TrimRight(string(raw), "\n"))
	return nil
}
