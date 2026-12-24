package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/mock"
	"github.com/noainred/thedvc_kms/internal/release"
	"github.com/noainred/thedvc_kms/internal/signing"
)

// The tour runs every feature that is built, against the mock environment,
// and checks each answer: what has to work works, and what has to be
// refused is refused. It stops at the first thing that is not as expected.
//
// Where the product has a command for a feature, the tour runs that
// command and shows what it prints. Where it only has an API so far (the
// gate node that will call it is not built yet), the tour is the caller.

const (
	mockEncKey  = "mock-enc"
	mockSignKey = "mock-sign"
)

type tourRun struct {
	e   *env
	w   io.Writer
	inv *mock.Inventory

	adm, gate, mon *caller

	n, total int

	// probe is the account the tour reads and changes.
	probeDevice, probeAccount string

	// What the signing step leaves for the upgrade step.
	rel        releaseFiles
	version    string
	badVersion string
}

func queryEscape(s string) string { return url.QueryEscape(s) }

func (t *tourRun) ok(format string, a ...any) {
	fmt.Fprintf(t.w, "  ✓ "+format+"\n", a...)
}

func (t *tourRun) note(format string, a ...any) {
	fmt.Fprintf(t.w, "    "+format+"\n", a...)
}

// tool runs one of the product's programs and shows its command line and
// what it printed. Paths inside the environment are shown without the
// environment's own path.
func (t *tourRun) tool(stdin, name string, args ...string) (string, error) {
	short := func(s string) string { return strings.ReplaceAll(s, t.e.Dir+string(filepath.Separator), "") }
	shown := make([]string, len(args))
	for i, a := range args {
		shown[i] = short(a)
	}
	fmt.Fprintf(t.w, "  $ %s %s\n", filepath.Base(name), strings.Join(shown, " "))
	out, err := runTool(stdin, name, args...)
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			fmt.Fprintf(t.w, "    │ %s\n", short(line))
		}
	}
	return out, err
}

// kmsd runs a command of the installed key node program against the admin
// socket.
func (t *tourRun) kmsd(stdin, cmd string, args ...string) (string, error) {
	return t.tool(stdin, t.e.kmsd(), append([]string{cmd, "-socket", t.e.adminSocket()}, args...)...)
}

func (t *tourRun) upgrade(cmd string, args ...string) (string, error) {
	return t.tool("", t.e.tool("dvc-upgrade"), append([]string{cmd, "-config", t.e.upgradeConfig()}, args...)...)
}

// refused checks that a request was refused with the HTTP status that is
// expected. Being accepted is the failure here.
func (t *tourRun) refused(what string, err error, status int) error {
	switch {
	case err == nil:
		return fmt.Errorf("%s: 거부돼야 하는데 받아들여졌습니다", what)
	case statusOf(err) != status:
		return fmt.Errorf("%s: %d 로 거부돼야 하는데 답이 다릅니다: %v", what, status, err)
	}
	t.ok("%s → 거부 (%v)", what, err)
	return nil
}

// mustFail checks that a program ended with an error.
func (t *tourRun) mustFail(what string, err error) error {
	if err == nil {
		return fmt.Errorf("%s: 거부돼야 하는데 받아들여졌습니다", what)
	}
	t.ok("%s → 거부", what)
	return nil
}

func (t *tourRun) getSecret(device, account, query string) (getOut, error) {
	var out getOut
	path := vaultPath(device, account)
	if query != "" {
		path += "?" + query
	}
	err := t.gate.call("GET", path, nil, &out)
	return out, err
}

// mask shows the start of a made-up value.
func mask(v []byte) string {
	s := strings.SplitN(string(v), "\n", 2)[0]
	if len(s) > 12 {
		s = s[:12] + "…"
	}
	return s
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func tour(e *env, w io.Writer) error {
	start := time.Now()
	inv, err := e.inventory()
	if err != nil {
		return err
	}
	if len(inv.Devices) == 0 {
		return errors.New("장비가 하나도 없는 환경입니다")
	}
	if _, ok := e.nodePID(); !ok {
		return fmt.Errorf("키 노드가 멈춰 있습니다. 먼저 \"dvc-mock start -dir %s\"", e.Dir)
	}
	if _, err := e.unseal(); err != nil {
		return err
	}
	t := &tourRun{e: e, w: w, inv: inv, adm: e.admin()}
	if t.gate, err = e.as(gateName); err != nil {
		return err
	}
	if t.mon, err = e.as(monitorName); err != nil {
		return err
	}
	t.probeDevice, t.probeAccount = inv.Devices[0].Name, inv.Devices[0].Accounts[0].Name
	for i := range inv.Devices {
		if inv.Devices[i].Class == mock.ClassVM {
			t.probeDevice, t.probeAccount = inv.Devices[i].Name, inv.Devices[i].Accounts[0].Name
			break
		}
	}

	steps := []struct {
		title string
		fn    func() error
	}{
		{"키 노드 상태", t.stepStatus},
		{"봉인과 봉인 해제 (키 조각 5개 중 3개)", t.stepSeal},
		{"용도별 키: 회전, 비활성화, 삭제 예약과 취소", t.stepKeys},
		{"봉투 암호화와 맥락 묶기", t.stepEncrypt},
		{"서명과 검증", t.stepSign},
		{"금고: 장비 계정의 비밀번호와 SSH 키", t.stepVault},
		{"금고 키 회전과 다시 감싸기", t.stepVaultRotation},
		{"키 API 접근 통제", t.stepAccess},
		{"감사 로그 검증", t.stepAudit},
		{"릴리스 서명", t.stepSigning},
		{"업그레이드: 설치, 자동 되돌림, 되돌리기", t.stepUpgrade},
	}
	t.total = len(steps)
	fmt.Fprintf(w, "the DVC Gate KMS 기능 둘러보기 · %s\n", e.Dir)
	fmt.Fprintf(w, "법인 %d개 · 장비 %s대 · 계정 %s건 (모두 지어낸 데이터)\n", len(inv.Corps), group(len(inv.Devices)), group(inv.Accounts()))
	for _, s := range steps {
		t.n++
		fmt.Fprintf(w, "\n[%d/%d] %s\n", t.n, t.total, s.title)
		if err := s.fn(); err != nil {
			return fmt.Errorf("%d단계 (%s): %w", t.n, s.title, err)
		}
	}
	vault, err := e.listVault()
	if err != nil {
		return err
	}
	if err := compareVault(inv, vault); err != nil {
		return fmt.Errorf("둘러보기 뒤 확인: %w", err)
	}
	fmt.Fprintf(w, "\n%d단계를 모두 통과했습니다 (%s). 금고 %s건은 장비 목록과 그대로 일치합니다.\n", t.total, time.Since(start).Round(time.Second), group(len(vault)))
	return nil
}

func (t *tourRun) stepStatus() error {
	if _, err := t.kmsd("", "status"); err != nil {
		return err
	}
	var st nodeStatus
	if err := t.mon.call("GET", "/v1/sys/status", nil, &st); err != nil {
		return err
	}
	if !st.Initialized || st.Sealed {
		return errors.New("키 노드가 열려 있지 않습니다")
	}
	t.ok("%s 가 키 API(TLS 1.3, 클라이언트 인증서)로 상태를 읽음: 버전 %s", monitorName, st.Version)
	if !st.MemoryLocked {
		t.note("참고: 메모리 잠금이 꺼져 있습니다. 권한 없이 띄운 목업이라 그렇고, 실제 서버에서는 켜져 있어야 합니다.")
	}
	return nil
}

func (t *tourRun) stepSeal() error {
	shares, err := t.e.loadShares()
	if err != nil {
		return err
	}
	if _, err := t.kmsd("", "seal"); err != nil {
		return err
	}
	_, err = t.getSecret(t.probeDevice, t.probeAccount, "reason="+queryEscape("둘러보기: 봉인 중 요청"))
	if err := t.refused("봉인된 동안 금고 값 요청", err, 503); err != nil {
		return err
	}

	// Two right shares and one that is not: the key node cannot tell which
	// one is wrong, so it forgets all three.
	wrong, err := hex.DecodeString(shares.Shares[2])
	if err != nil {
		return err
	}
	wrong[len(wrong)/2] ^= 0xff
	t.note("키 조각 2개는 맞게, 3번째는 한 글자를 바꿔서 넣어 봅니다 (조각은 화면에 나오지 않습니다)")
	for _, sh := range shares.Shares[:2] {
		if _, err := t.kmsd(sh+"\n", "unseal"); err != nil {
			return err
		}
	}
	_, err = t.kmsd(hex.EncodeToString(wrong)+"\n", "unseal")
	if err := t.mustFail("틀린 조각이 섞인 봉인 해제", err); err != nil {
		return err
	}
	st, err := t.e.status()
	if err != nil {
		return err
	}
	if !st.Sealed || st.Progress != 0 {
		return errors.New("틀린 조각 뒤에 키 노드가 넣은 조각을 버리지 않았습니다")
	}
	t.ok("키 노드는 여전히 봉인돼 있고 넣었던 조각을 모두 버림 (0/%d)", st.Threshold)

	for _, sh := range shares.Shares[:shares.Threshold] {
		if _, err := t.kmsd(sh+"\n", "unseal"); err != nil {
			return err
		}
	}
	if _, err := t.getSecret(t.probeDevice, t.probeAccount, "reason="+queryEscape("둘러보기: 봉인 해제 뒤 요청")); err != nil {
		return err
	}
	t.ok("맞는 조각 %d개로 봉인 해제 · 금고 값 요청이 다시 처리됨", shares.Threshold)
	return nil
}

// ensureKey makes a purpose key of the tour if it is not there yet.
func (t *tourRun) ensureKey(name, typ string) error {
	var k kms.KeyInfo
	err := t.adm.call("GET", "/v1/keys/"+name, nil, &k)
	if statusOf(err) == 404 {
		err = t.adm.call("POST", "/v1/keys", map[string]string{"name": name, "type": typ}, &k)
		if err == nil {
			t.ok("키 %s (%s) 만듦", name, typ)
		}
	}
	if err != nil {
		return err
	}
	if k.State != kms.StateActive {
		return fmt.Errorf("키 %s 이(가) %s 상태입니다. 이전 둘러보기가 중간에 멈춘 것 같습니다: \"kmsd enable %s\"", name, k.State, name)
	}
	return nil
}

type cryptoIn struct {
	Plaintext  []byte            `json:"plaintext,omitempty"`
	Ciphertext string            `json:"ciphertext,omitempty"`
	Message    []byte            `json:"message,omitempty"`
	Signature  string            `json:"signature,omitempty"`
	Context    map[string]string `json:"context,omitempty"`
}

type cryptoOut struct {
	Plaintext  []byte `json:"plaintext"`
	Ciphertext string `json:"ciphertext"`
	Signature  string `json:"signature"`
	Valid      bool   `json:"valid"`
}

func (t *tourRun) stepKeys() error {
	if err := t.ensureKey(mockEncKey, kms.TypeAES); err != nil {
		return err
	}
	if err := t.ensureKey(mockSignKey, kms.TypeEd25519); err != nil {
		return err
	}
	if _, err := t.kmsd("", "rotate", mockEncKey); err != nil {
		return err
	}
	ctx := map[string]string{"purpose": "tour"}
	plain := []byte("둘러보기에서 암호화한 값")
	var enc, dec cryptoOut
	if err := t.adm.call("POST", "/v1/keys/"+mockEncKey+"/encrypt", cryptoIn{Plaintext: plain, Context: ctx}, &enc); err != nil {
		return err
	}
	decrypt := func() error {
		dec = cryptoOut{}
		return t.adm.call("POST", "/v1/keys/"+mockEncKey+"/decrypt", cryptoIn{Ciphertext: enc.Ciphertext, Context: ctx}, &dec)
	}

	if _, err := t.kmsd("", "disable", mockEncKey); err != nil {
		return err
	}
	if err := t.refused("비활성화한 키로 복호화", decrypt(), 409); err != nil {
		return err
	}
	var k kms.KeyInfo
	if err := t.adm.call("POST", "/v1/keys/"+mockEncKey+"/schedule-deletion", nil, &k); err != nil {
		return err
	}
	if k.State != kms.StatePendingDeletion || k.DeleteAfter == nil {
		return fmt.Errorf("삭제를 예약했는데 키 상태가 %s 입니다", k.State)
	}
	t.ok("삭제 예약: %s 에 삭제 (%d일 유예)", k.DeleteAfter.Local().Format("2006-01-02"), kms.DeletionGraceDays)
	if err := t.refused("삭제 예정인 키로 복호화", decrypt(), 409); err != nil {
		return err
	}
	if err := t.adm.call("POST", "/v1/keys/"+mockEncKey+"/cancel-deletion", nil, &k); err != nil {
		return err
	}
	t.ok("삭제 취소 → %s", k.State)
	if _, err := t.kmsd("", "enable", mockEncKey); err != nil {
		return err
	}
	if err := decrypt(); err != nil {
		return err
	}
	if !bytes.Equal(dec.Plaintext, plain) {
		return errors.New("다시 켠 키로 푼 값이 원래 값과 다릅니다")
	}
	t.ok("다시 켠 뒤 복호화 · 원래 값과 같음")

	if err := t.adm.call("GET", "/v1/keys/"+mockEncKey, nil, &k); err != nil {
		return err
	}
	err := t.adm.call("POST", fmt.Sprintf("/v1/keys/%s/versions/%d/retire", mockEncKey, k.Latest-1), nil, nil)
	if err := t.refused("키 노드가 값을 갖고 있지 않은 키의 옛 버전 폐기", err, 400); err != nil {
		return err
	}
	t.note("이 키로 암호화한 값은 호출자가 갖고 있어서, 옛 버전이 아직 필요한지 키 노드가 알 수 없습니다.")
	_, err = t.kmsd("", "keys")
	return err
}

func (t *tourRun) stepEncrypt() error {
	const key = kms.OTPSeedKey
	ctx := map[string]string{"account": "mock.user@c01.mock.example"}
	seed, err := randomText(32)
	if err != nil {
		return err
	}
	plain := []byte(mockPrefix + seed)
	var enc, dec cryptoOut
	if err := t.gate.call("POST", "/v1/keys/"+key+"/encrypt", cryptoIn{Plaintext: plain, Context: ctx}, &enc); err != nil {
		return err
	}
	t.ok("%s 가 %s 로 암호화: %s", gateName, key, clipText(enc.Ciphertext, 40))
	if err := t.gate.call("POST", "/v1/keys/"+key+"/decrypt", cryptoIn{Ciphertext: enc.Ciphertext, Context: ctx}, &dec); err != nil {
		return err
	}
	if !bytes.Equal(dec.Plaintext, plain) {
		return errors.New("푼 값이 원래 값과 다릅니다")
	}
	t.ok("같은 맥락으로 복호화 · 원래 값과 같음")

	other := map[string]string{"account": "someone.else@c02.mock.example"}
	err = t.gate.call("POST", "/v1/keys/"+key+"/decrypt", cryptoIn{Ciphertext: enc.Ciphertext, Context: other}, nil)
	if err := t.refused("다른 계정의 맥락으로 복호화", err, 400); err != nil {
		return err
	}
	err = t.gate.call("POST", "/v1/keys/"+kms.VaultKey(t.e.Meta.Region)+"/decrypt", cryptoIn{Ciphertext: enc.Ciphertext, Context: ctx}, nil)
	if err := t.refused("다른 키의 암호문인 것처럼 복호화", err, 400); err != nil {
		return err
	}
	err = t.gate.call("POST", "/v1/keys/"+mockEncKey+"/encrypt", cryptoIn{Plaintext: plain, Context: ctx}, nil)
	if err := t.refused(gateName+" 가 허용 목록에 없는 키로 암호화", err, 403); err != nil {
		return err
	}

	if _, err := t.kmsd("", "rotate", key); err != nil {
		return err
	}
	var re cryptoOut
	if err := t.gate.call("POST", "/v1/keys/"+key+"/rewrap", cryptoIn{Ciphertext: enc.Ciphertext, Context: ctx}, &re); err != nil {
		return err
	}
	if re.Ciphertext == enc.Ciphertext {
		return errors.New("다시 감쌌는데 암호문이 그대로입니다")
	}
	for name, ct := range map[string]string{"옛 버전의 암호문": enc.Ciphertext, "새 버전으로 다시 감싼 암호문": re.Ciphertext} {
		dec = cryptoOut{}
		if err := t.gate.call("POST", "/v1/keys/"+key+"/decrypt", cryptoIn{Ciphertext: ct, Context: ctx}, &dec); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !bytes.Equal(dec.Plaintext, plain) {
			return fmt.Errorf("%s 을(를) 푼 값이 원래 값과 다릅니다", name)
		}
	}
	t.ok("회전 뒤: 옛 암호문도 풀리고, 값을 꺼내지 않고 새 버전으로 다시 감쌈")
	return nil
}

func (t *tourRun) stepSign() error {
	msg := []byte("둘러보기 서명 대상 " + time.Now().UTC().Format(time.RFC3339))
	var sig, res cryptoOut
	if err := t.adm.call("POST", "/v1/keys/"+mockSignKey+"/sign", cryptoIn{Message: msg}, &sig); err != nil {
		return err
	}
	verify := func(m []byte) (bool, error) {
		res = cryptoOut{}
		err := t.adm.call("POST", "/v1/keys/"+mockSignKey+"/verify", cryptoIn{Message: m, Signature: sig.Signature}, &res)
		return res.Valid, err
	}
	if ok, err := verify(msg); err != nil || !ok {
		return fmt.Errorf("방금 만든 서명이 검증되지 않습니다: %v", err)
	}
	t.ok("%s (Ed25519) 로 서명하고 검증: %s", mockSignKey, clipText(sig.Signature, 40))
	if ok, err := verify(append([]byte("x"), msg...)); err != nil || ok {
		return fmt.Errorf("바뀐 내용의 서명이 검증됐습니다: %v", err)
	}
	t.ok("내용이 한 글자 바뀌면 검증 실패")

	if _, err := t.kmsd("", "rotate", mockSignKey); err != nil {
		return err
	}
	var k kms.KeyInfo
	if err := t.adm.call("GET", "/v1/keys/"+mockSignKey, nil, &k); err != nil {
		return err
	}
	if err := t.adm.call("POST", fmt.Sprintf("/v1/keys/%s/versions/%d/retire", mockSignKey, k.Latest-1), nil, nil); err != nil {
		return err
	}
	if ok, err := verify(msg); err != nil || !ok {
		return fmt.Errorf("폐기한 버전의 서명이 검증되지 않습니다: %v", err)
	}
	t.ok("회전하고 옛 버전(v%d)의 비밀 부분을 폐기한 뒤에도 옛 서명은 검증됨 (공개키는 남음)", k.Latest-1)
	return nil
}

func (t *tourRun) stepVault() error {
	vault, err := t.e.listVault()
	if err != nil {
		return err
	}
	if err := compareVault(t.inv, vault); err != nil {
		return err
	}
	t.ok("금고 %s건 = 법인 %d개의 장비 %s대에 있는 계정 전부", group(len(vault)), len(t.inv.Corps), group(len(t.inv.Devices)))
	byClass := t.inv.ByClass("")
	for _, class := range mock.Classes {
		if c, ok := byClass[class]; ok {
			t.note("%s %s대 · 계정 %s건", mock.ClassLabel(class), group(c.Devices), group(c.Accounts))
		}
	}

	dev, acct := t.probeDevice, t.probeAccount
	reason := "reason=" + queryEscape("둘러보기: 세션 S-MOCK-1")
	cur, err := t.getSecret(dev, acct, reason)
	if err != nil {
		return err
	}
	t.ok("%s 가 %s/%s 꺼냄 (사유 기록) · v%d · %s", gateName, dev, acct, cur.Info.Version, mask(cur.Value))

	next, err := newSecret(mock.KindPassword)
	if err != nil {
		return err
	}
	var info kms.SecretInfo
	if err := t.gate.call("PUT", vaultPath(dev, acct), putIn{Kind: mock.KindPassword, Value: next}, &info); err != nil {
		return err
	}
	if info.Version != cur.Info.Version+1 {
		return fmt.Errorf("새 비밀번호의 버전이 v%d 입니다 (v%d 여야 함)", info.Version, cur.Info.Version+1)
	}
	old, err := t.getSecret(dev, acct, fmt.Sprintf("version=%d&%s", cur.Info.Version, reason))
	if err != nil {
		return err
	}
	now, err := t.getSecret(dev, acct, reason)
	if err != nil {
		return err
	}
	if !bytes.Equal(old.Value, cur.Value) || !bytes.Equal(now.Value, next) {
		return errors.New("비밀번호를 바꾼 뒤 읽은 값이 맞지 않습니다")
	}
	t.ok("비밀번호 변경 → v%d · 이전 버전 v%d 도 아직 읽힘 (최근 %d개 보관)", info.Version, cur.Info.Version, kms.KeepSecretVersions)

	for i := range t.inv.Devices {
		d := &t.inv.Devices[i]
		found := false
		for _, a := range d.Accounts {
			if a.Kind != mock.KindSSHKey {
				continue
			}
			key, err := t.getSecret(d.Name, a.Name, reason)
			if err != nil {
				return err
			}
			if !bytes.HasPrefix(key.Value, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
				return fmt.Errorf("%s/%s 의 값이 SSH 키가 아닙니다", d.Name, a.Name)
			}
			t.ok("SSH 키 계정 %s/%s 꺼냄 · %s", d.Name, a.Name, key.Info.Kind)
			found = true
			break
		}
		if found {
			break
		}
	}

	// Remove an entry and put it back: the last device of the inventory,
	// so that the account the other steps use stays as it is.
	last := &t.inv.Devices[len(t.inv.Devices)-1]
	la := last.Accounts[0]
	if err := t.gate.call("DELETE", vaultPath(last.Name, la.Name), nil, nil); err != nil {
		return err
	}
	_, err = t.getSecret(last.Name, la.Name, reason)
	if err := t.refused("지운 계정 "+last.Name+"/"+la.Name+" 요청", err, 404); err != nil {
		return err
	}
	again, err := newSecret(la.Kind)
	if err != nil {
		return err
	}
	if err := t.gate.call("PUT", vaultPath(last.Name, la.Name), putIn{Kind: la.Kind, Value: again}, &info); err != nil {
		return err
	}
	t.ok("다시 등록 → v%d", info.Version)
	_, err = t.getSecret("no-such-device", "root", reason)
	return t.refused("없는 장비 요청", err, 404)
}

func (t *tourRun) stepVaultRotation() error {
	key := kms.VaultKey(t.e.Meta.Region)
	if _, err := t.kmsd("", "rotate", key); err != nil {
		return err
	}
	var k kms.KeyInfo
	if err := t.adm.call("GET", "/v1/keys/"+key, nil, &k); err != nil {
		return err
	}
	prev := k.Latest - 1
	retire := fmt.Sprintf("/v1/keys/%s/versions/%d/retire", key, prev)
	err := t.adm.call("POST", retire, nil, nil)
	if err := t.refused(fmt.Sprintf("금고 값이 아직 쓰는 옛 버전 v%d 폐기", prev), err, 409); err != nil {
		return err
	}
	var res kms.RewrapResult
	started := time.Now()
	if err := t.adm.call("POST", "/v1/vault/rewrap", nil, &res); err != nil {
		return err
	}
	if res.Failed != 0 {
		return fmt.Errorf("다시 감싸지 못한 값이 %d건 있습니다", res.Failed)
	}
	t.ok("금고 전체를 v%d 로 다시 감쌈: %s건 (%s)", k.Latest, group(res.Rewrapped), time.Since(started).Round(time.Millisecond))
	if err := t.adm.call("POST", retire, nil, &k); err != nil {
		return err
	}
	t.ok("옛 버전 v%d 폐기 · 되돌릴 수 없음", prev)
	got, err := t.getSecret(t.probeDevice, t.probeAccount, "reason="+queryEscape("둘러보기: 회전 뒤 확인"))
	if err != nil {
		return err
	}
	t.ok("회전 뒤에도 %s/%s 이(가) 그대로 읽힘 · %s", t.probeDevice, t.probeAccount, mask(got.Value))
	return nil
}

// auditSince reads the audit log entries written after offset.
func auditSince(path string, offset int64) ([]audit.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func (t *tourRun) stepAccess() error {
	before := fileSize(t.e.auditLog())
	vaultKey := kms.VaultKey(t.e.Meta.Region)
	probe := vaultPath(t.probeDevice, t.probeAccount)

	err := t.mon.call("GET", probe, nil, nil)
	if err := t.refused(monitorName+" (상태만 허용) 가 금고 값 요청", err, 403); err != nil {
		return err
	}
	err = t.gate.call("POST", "/v1/keys/"+vaultKey+"/rotate", nil, nil)
	if err := t.refused(gateName+" 가 키 회전 요청", err, 403); err != nil {
		return err
	}
	err = t.gate.call("GET", "/v1/vault", nil, nil)
	if err := t.refused(gateName+" 가 금고 전체 목록 요청", err, 403); err != nil {
		return err
	}
	unlisted, err := t.e.as(unlistedName)
	if err != nil {
		return err
	}
	err = unlisted.call("GET", "/v1/sys/status", nil, nil)
	if err := t.refused("설정에 없는 호출자 "+unlistedName+" (인증서는 유효)", err, 403); err != nil {
		return err
	}

	denied := 0
	entries, err := auditSince(t.e.auditLog(), before)
	if err != nil {
		return err
	}
	for _, en := range entries {
		if en.Action == "api.denied" && en.Outcome == audit.OutcomeDenied {
			denied++
			t.note("감사 로그 #%d · %s · %s · 필요한 권한 %s", en.Seq, en.Actor, en.Target, en.Detail["reason"])
		}
	}
	if denied != 4 {
		return fmt.Errorf("거부 4건이 감사 로그에 남아야 하는데 %d건입니다", denied)
	}
	t.ok("거부된 요청 4건이 모두 감사 로그에 남음")

	// These two never get as far as a request: the TLS handshake fails.
	for name, what := range map[string]string{
		strangerName: "다른 CA가 서명한 인증서",
		"":           "인증서 없이",
	} {
		c, err := t.e.as(name)
		if err != nil {
			return err
		}
		err = c.call("GET", "/v1/sys/status", nil, nil)
		if err == nil || statusOf(err) != 0 {
			return fmt.Errorf("%s 접속: 연결부터 거부돼야 하는데: %v", what, err)
		}
		t.ok("%s 접속 → TLS 연결 거부", what)
	}
	return nil
}

func (t *tourRun) stepAudit() error {
	keysFile := t.e.p("run", "audit-keys.json")
	tampered := t.e.p("run", "audit-tampered.log")
	defer os.Remove(keysFile)
	defer os.Remove(tampered)

	keys, err := runTool("", t.e.kmsd(), "audit-keys", "-socket", t.e.adminSocket())
	if err != nil {
		return err
	}
	if err := os.WriteFile(keysFile, []byte(keys+"\n"), 0o600); err != nil {
		return err
	}
	t.note("kmsd audit-keys 로 감사 로그 서명 키의 공개키를 받아 둠 (run/audit-keys.json)")
	if _, err := t.tool("", t.e.kmsd(), "audit-verify", "-log", t.e.auditLog(), "-keys", keysFile); err != nil {
		return err
	}
	t.ok("해시 사슬과 서명이 모두 맞음 · 키 노드 없이 파일만으로 검증")

	// The same check on a copy in which one entry was changed.
	raw, err := os.ReadFile(t.e.auditLog())
	if err != nil {
		return err
	}
	lines := bytes.Split(raw, []byte("\n"))
	changed := -1
	for i := len(lines) / 2; i < len(lines); i++ {
		if bytes.Contains(lines[i], []byte(`"outcome":"denied"`)) {
			lines[i] = bytes.Replace(lines[i], []byte(`"outcome":"denied"`), []byte(`"outcome":"ok"`), 1)
			changed = i
			break
		}
	}
	if changed < 0 {
		return errors.New("고쳐 볼 거부 기록을 감사 로그에서 찾지 못했습니다")
	}
	if err := os.WriteFile(tampered, bytes.Join(lines, []byte("\n")), 0o600); err != nil {
		return err
	}
	t.note("사본에서 %d번째 기록의 결과를 \"denied\" 에서 \"ok\" 로 고쳐 봅니다", changed+1)
	_, err = t.tool("", t.e.kmsd(), "audit-verify", "-log", tampered, "-keys", keysFile)
	return t.mustFail("한 줄을 고친 감사 로그의 검증", err)
}

func (t *tourRun) stepSigning() error {
	// Every tour installs something newer than the last one did.
	minor := t.e.Meta.NextMinor
	t.e.Meta.NextMinor += 2
	if err := t.e.saveMeta(); err != nil {
		return err
	}
	t.version, t.badVersion = fmt.Sprintf("1.%d.0", minor), fmt.Sprintf("1.%d.0", minor+1)

	rel, err := t.e.makeRelease(t.version, t.version)
	if err != nil {
		return err
	}
	t.rel = rel
	dir := t.e.releaseDir(t.version)
	t.ok("kmsd %s 빌드 → 묶음 → 서명 (releases/%s/)", t.version, t.version)
	t.note("dvc-release sign 은 비밀번호를 터미널에서만 받습니다. 목업은 같은 서명 코드를 저장해 둔 목업 비밀번호로 돌립니다.")
	verify := func(bundle string) (string, error) {
		return t.tool("", t.e.tool("dvc-release"), "verify", "-config", t.e.policyFile(), "-trust", t.e.trustFile(), "-manifest", rel.Manifest, "-bundle", bundle)
	}
	if _, err := verify(rel.Bundle); err != nil {
		return err
	}
	t.ok("서명한 릴리스를 서버와 같은 방법으로 확인")

	// One byte more than what was signed.
	raw, err := os.ReadFile(rel.Bundle)
	if err != nil {
		return err
	}
	changedDir := filepath.Join(dir, "changed")
	if err := os.Mkdir(changedDir, 0o700); err != nil {
		return err
	}
	changed := filepath.Join(changedDir, filepath.Base(rel.Bundle))
	if err := os.WriteFile(changed, append(raw, 0), 0o644); err != nil {
		return err
	}
	_, err = verify(changed)
	if err := t.mustFail("서명 뒤에 1바이트가 바뀐 묶음", err); err != nil {
		return err
	}

	wrongDir := filepath.Join(dir, "wrong-password")
	if err := os.Mkdir(wrongDir, 0o700); err != nil {
		return err
	}
	_, err = t.e.signRelease(t.version, rel.Bundle, wrongDir, []byte("not-the-password"))
	if !errors.Is(err, signing.ErrPassword) {
		return fmt.Errorf("틀린 비밀번호로 서명 키가 열렸거나 다른 오류입니다: %v", err)
	}
	t.ok("틀린 비밀번호로는 서명 키가 열리지 않음")

	// The same manifest, signed by a key the server does not pin.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(rel.Manifest)
	if err != nil {
		return err
	}
	otherSig := filepath.Join(dir, "signed-by-another-key.sig")
	if err := os.WriteFile(otherSig, release.EncodeSignatures(release.Sign(manifest, stranger)), 0o644); err != nil {
		return err
	}
	_, err = t.upgrade("verify", "-manifest", rel.Manifest, "-sig", otherSig)
	return t.mustFail("서버가 모르는 키로 서명한 릴리스", err)
}

func (t *tourRun) stepUpgrade() error {
	logBefore := fileSize(t.e.upgradeAuditLog())
	st, err := t.e.status()
	if err != nil {
		return err
	}
	from := st.Version
	relArgs := []string{"-manifest", t.rel.Manifest, "-sig", t.rel.Signatures, "-bundle", t.rel.Bundle}
	if _, err := t.upgrade("verify", relArgs...); err != nil {
		return err
	}
	if _, err := t.upgrade("install", relArgs...); err != nil {
		return err
	}
	// reopened checks which version runs after a restart, that the key
	// node came up sealed, and that the vault is still there once it is
	// unsealed.
	reopened := func(want string) error {
		st, err := t.e.waitForNode(10 * time.Second)
		if err != nil {
			return err
		}
		if st.Version != want {
			return fmt.Errorf("키 노드가 %s 라고 답합니다 (%s 이어야 함)", st.Version, want)
		}
		if !st.Sealed {
			return errors.New("재시작한 키 노드가 봉인돼 있지 않습니다")
		}
		if _, err := t.e.unseal(); err != nil {
			return err
		}
		if _, err := t.getSecret(t.probeDevice, t.probeAccount, "reason="+queryEscape("둘러보기: 업그레이드 뒤 확인")); err != nil {
			return err
		}
		t.ok("키 노드 %s · 재시작해서 봉인됨 → 키 조각으로 봉인 해제 → 금고 그대로", want)
		return nil
	}
	if err := reopened(t.version); err != nil {
		return err
	}

	_, err = t.upgrade("install", relArgs...)
	if err := t.mustFail("이미 설치된 버전과 같은 릴리스", err); err != nil {
		return err
	}

	// A release that is signed and intact, but whose program answers with
	// another version than the manifest names.
	bad, err := t.e.makeRelease(t.badVersion, "0.0.0-mock")
	if err != nil {
		return err
	}
	t.note("%s 은(는) 서명은 맞지만 안의 프로그램이 다른 버전이라고 답하는 릴리스입니다. 설치 도구가 기다렸다가 되돌립니다 (10초쯤).", t.badVersion)
	_, err = t.upgrade("install", "-manifest", bad.Manifest, "-sig", bad.Signatures, "-bundle", bad.Bundle)
	if err := t.mustFail("새 버전으로 올라오지 않는 릴리스", err); err != nil {
		return err
	}
	if err := reopened(t.version); err != nil {
		return err
	}

	if _, err := t.upgrade("rollback"); err != nil {
		return err
	}
	if err := reopened(from); err != nil {
		return err
	}
	if _, err := t.upgrade("status"); err != nil {
		return err
	}
	entries, err := auditSince(t.e.upgradeAuditLog(), logBefore)
	if err != nil {
		return err
	}
	var actions []string
	for _, en := range entries {
		actions = append(actions, en.Action)
	}
	t.note("설치 도구의 감사 로그: %s", strings.Join(actions, " → "))
	return nil
}
