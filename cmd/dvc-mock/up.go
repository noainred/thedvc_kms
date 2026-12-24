package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/noainred/thedvc_kms/internal/mock"
)

// upOptions is what "dvc-mock up" is asked for.
type upOptions struct {
	Dir    string
	Spec   mock.Spec
	Listen string
	Source string
}

// up makes a mock environment from nothing: the inventory, the programs,
// the certificates, a signed first release installed by the real
// installer, an initialized and unsealed key node, and a vault that holds
// a secret for every account of the inventory.
func up(o upOptions, w io.Writer) (err error) {
	start := time.Now()
	if err := supported(); err != nil {
		return err
	}
	if err := checkLoopback(o.Listen); err != nil {
		return err
	}
	inv, err := mock.Build(o.Spec)
	if err != nil {
		return err
	}
	src, err := findSource(o.Source)
	if err != nil {
		return err
	}
	e, err := createEnv(o.Dir, meta{
		Format: 1, Created: time.Now().UTC().Truncate(time.Second),
		Spec: o.Spec, Region: region, Listen: o.Listen, Source: src, NextMinor: 1,
	})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			fmt.Fprintf(w, "\n중간에 멈췄습니다. 만들다 만 환경은 \"dvc-mock down -purge -dir %s\" 로 지운 뒤 다시 만드세요.\n", e.Dir)
		}
	}()

	fmt.Fprintf(w, "the DVC Gate KMS 목업 환경을 만듭니다: %s\n", e.Dir)
	fmt.Fprintln(w, "시연과 시험용입니다. 키 조각과 서명 키 비밀번호를 디스크에 두므로 실제 운영에 쓰면 안 됩니다.")
	const steps = 7
	step := func(n int, title string) { fmt.Fprintf(w, "\n[%d/%d] %s\n", n, steps, title) }

	step(1, fmt.Sprintf("장비 목록 만들기 (지어낸 데이터) · 법인 %d개", len(inv.Corps)))
	inv.Summary(w)
	if err := e.writeInventory(inv); err != nil {
		return err
	}
	fmt.Fprintf(w, "  → inventory.json, inventory.csv\n")

	step(2, "실행 파일 빌드")
	for _, t := range []struct{ name, pkg string }{
		{"dvc-mock", "./cmd/dvc-mock"},
		{"dvc-release", "./cmd/dvc-release"},
		{"dvc-upgrade", "./cmd/dvc-upgrade"},
	} {
		if err := goBuild(src, t.pkg, "", e.tool(t.name)); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "  dvc-release, dvc-upgrade, dvc-mock → tools/\n")

	step(3, "인증서 만들기")
	if err := e.makeCertificates(); err != nil {
		return err
	}
	fmt.Fprintf(w, "  노드 CA · 키 노드 %s · 호출자 %s, %s\n", nodeName, gateName, monitorName)
	fmt.Fprintf(w, "  거부 시험용: %s (목록에 없는 호출자), %s (다른 CA의 인증서)\n", unlistedName, strangerName)
	if err := e.writeNodeConfig(); err != nil {
		return err
	}

	step(4, "릴리스 서명 키와 첫 릴리스 "+firstVersion)
	key, err := e.makeSigningKey()
	if err != nil {
		return err
	}
	out, err := runTool("", e.tool("dvc-release"), "trust", "-required", "1", "-out", e.trustFile(), e.signingKey()+".pub")
	if err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	fmt.Fprintf(w, "  서명 키 %s\n", key.ID)
	rel, err := e.makeRelease(firstVersion, firstVersion)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "  kmsd %s 빌드 → 묶음 → 서명 (releases/%s/)\n", firstVersion, firstVersion)

	step(5, "설치 도구로 설치하고 키 노드 시작")
	if err := e.writeUpgradeConfig(); err != nil {
		return err
	}
	out, err = e.install(rel)
	if err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	fmt.Fprintf(w, "  dvc-upgrade: %s\n", out)
	if _, err := e.waitForNode(10 * time.Second); err != nil {
		return err
	}
	fmt.Fprintf(w, "  키 API https://%s (TLS 1.3, 클라이언트 인증서 필수) · 관리 소켓 run/admin.sock\n", e.Meta.Listen)

	step(6, "키 노드 초기화와 봉인 해제")
	if err := e.initNode(); err != nil {
		return err
	}
	st, err := e.unseal()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "  키 조각 %d개 중 %d개로 봉인 해제 · 리전 %s\n", st.Shares, st.Threshold, st.Region)
	fmt.Fprintf(w, "  (목업 전용) 키 조각을 secrets/key-shares.json 에 저장했습니다\n")

	step(7, fmt.Sprintf("금고에 장비 계정 %s건 넣기 (%s 가 키 API로)", group(inv.Accounts()), gateName))
	fillStart := time.Now()
	if err := e.fillVault(inv, w); err != nil {
		return err
	}
	vault, err := e.listVault()
	if err != nil {
		return err
	}
	if err := compareVault(inv, vault); err != nil {
		return err
	}
	fmt.Fprintf(w, "  금고 %s건 · 장비 목록과 일치 · %s\n", group(len(vault)), time.Since(fillStart).Round(time.Second))

	fmt.Fprintf(w, "\n목업 환경이 준비됐습니다 (%s).\n\n", time.Since(start).Round(time.Second))
	printNext(w, e, inv)
	return nil
}

func printNext(w io.Writer, e *env, inv *mock.Inventory) {
	m := e.tool("dvc-mock")
	last := inv.Corps[len(inv.Corps)-1].Code
	first := "장비 계정"
	if len(inv.Devices) > 0 {
		first = inv.Devices[0].Name + " " + inv.Devices[0].Accounts[0].Name
	}
	fmt.Fprintf(w, "다음에 해 볼 것 (도구: %s)\n", m)
	mock.WriteTable(w, "  ", [][]string{
		{"dvc-mock tour -dir " + e.Dir, "지금까지 만든 기능을 차례로 실행"},
		{"dvc-mock status -dir " + e.Dir, "환경 상태와 법인별 장비 수"},
		{"dvc-mock ls -dir " + e.Dir + " -corp " + last + " -class vhost", "금고 목록 (법인과 종류로 좁혀서)"},
		{"dvc-mock get -dir " + e.Dir + " -reason 시연 " + first, "값 하나 꺼내기"},
		{"dvc-mock down -dir " + e.Dir, "키 노드 멈추기 (-purge 를 붙이면 환경까지 삭제)"},
	})
}

func (e *env) writeInventory(inv *mock.Inventory) error {
	raw, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	if err := writeNewFile(e.p("inventory.json"), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(e.p("inventory.csv"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// A byte order mark, so that a spreadsheet program reads the Korean
	// column names as UTF-8.
	if _, err := f.WriteString("\ufeff"); err != nil {
		f.Close()
		return err
	}
	if err := inv.WriteCSV(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// inventory is the inventory of an environment. It is built again from
// the stored Spec, which always gives the same devices.
func (e *env) inventory() (*mock.Inventory, error) {
	return mock.Build(e.Meta.Spec)
}
