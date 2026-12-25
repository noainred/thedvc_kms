package mailer

import "github.com/noainred/thedvc_kms/internal/account"

// nodeText words what happened to a node. The mails name the node, as the
// administrators named it; no address, and not what a stranger wrote into
// a certificate. ok is false for something there are no words for.
func nodeText(m account.Mail, contact, at, until string, add func(format string, args ...any)) (subject string, ok bool) {
	who := func() {
		if len(m.By) != 0 {
			add("승인: %s · %s", shorts(m.By), at)
		} else {
			add("때: %s", at)
		}
	}
	switch m.Result {
	case account.NodeCode:
		subject = "노드 등록 코드가 만들어졌습니다"
		add("키 노드 서버에서 %s 노드의 등록 코드를 만들었습니다. 이 코드로 서버 한 대가 %s 노드의 인증서를 받습니다. %s까지 한 번만 쓸 수 있습니다.", m.Account, m.Account, until)
		add("사유: %s", m.Reason)
		who()
	case account.NodeEnrolled:
		subject = "노드가 등록됐습니다"
		add("서버 한 대가 %s 노드로 등록됐습니다. 그 전에 같은 이름으로 쓰던 인증서는 이제 받지 않습니다.", m.Account)
		who()
	case account.NodeRevoked:
		subject = "노드의 인증서를 폐기했습니다"
		add("%s 노드의 인증서를 폐기했습니다. 이 노드는 키 노드에 들어오지 못합니다. 폐기한 때: %s", m.Account, at)
		add("사유: %s", m.Reason)
		add("다시 쓰려면 등록 코드를 새로 만들어 등록해야 합니다.")
	case account.NodeCopied:
		subject = "노드의 인증서가 복사된 것으로 보여 차단했습니다"
		add("%s 노드가 이미 새것으로 바꾼 인증서를 누군가 다시 썼습니다. 인증서와 개인 키가 다른 곳에도 있다는 뜻이고, 어느 쪽이 진짜 노드인지 키 노드는 알 수 없어 둘 다 막았습니다. 확인한 때: %s", m.Account, at)
		add("서버를 이전 상태로 되돌렸거나 통째로 복제했다면 그 때문일 수 있습니다. 그런 일이 없었다면 침해를 의심하고 그 서버부터 확인해 주세요.")
		add("확인한 뒤 등록 코드를 새로 만들어 다시 등록하면 됩니다. 어느 주소에서 왔는지는 키 노드의 감사 로그에 있습니다.")
	case account.NodeUnknown:
		subject = "발급한 기록이 없는 노드 인증서가 쓰였습니다"
		if m.Account != "" {
			add("노드 CA가 서명한 것은 맞지만 키 노드에 발급 기록이 없는 인증서로 누군가 접속을 시도했습니다. 인증서의 이름: %s · 확인한 때: %s", m.Account, at)
		} else {
			add("노드 CA가 서명한 것은 맞지만 키 노드에 발급 기록이 없는 인증서로 누군가 접속을 시도했습니다. 확인한 때: %s", at)
		}
		add("접속은 막았습니다. 키 노드를 백업에서 복원한 뒤라면 복원 전에 발급한 인증서일 수 있습니다. 그렇지 않다면 노드 CA의 키가 새어 나갔을 수 있으니 노드 CA를 새 키로 바꿔 주세요.")
	case account.NodeEnding:
		subject = "노드가 인증서를 갱신하지 못하고 있습니다"
		add("%s 노드의 인증서가 %s에 끝납니다. 노드는 인증서를 스스로 갱신하는데 아직 하지 못했습니다.", m.Account, until)
		add("노드가 꺼져 있거나 키 노드에 닿지 못하는 상태일 수 있습니다. 끝나면 등록 코드를 새로 만들어 다시 등록해야 합니다.")
		return subject, true
	case account.NodeCA:
		subject = "노드 CA의 인증서가 바뀌었습니다"
		add("키 노드에 노드 CA의 새 인증서를 넣었습니다. %s까지 쓸 수 있습니다. 노드들은 새 인증서를 스스로 받아 갑니다.", until)
		who()
	case account.NodeCARoot:
		subject = "루트 CA가 바뀌어 모든 노드를 차단했습니다"
		add("키 노드에 다른 루트 CA가 서명한 노드 CA 인증서를 넣었습니다. %s까지 쓸 수 있습니다. 그 전에 발급한 노드 인증서는 모두 막았습니다.", until)
		add("게이트 노드와 포털마다 등록 코드를 새로 만들어 다시 등록해야 합니다. 그때까지 그 노드들은 키 노드에 들어오지 못합니다.")
		who()
	case account.NodeCAEnding:
		subject = "노드 CA의 인증서가 곧 끝납니다"
		add("노드 CA의 인증서가 %s에 끝납니다. 끝나면 모든 노드가 키 노드에 들어오지 못합니다.", until)
		add("키 노드 서버에서 kmsd ca request -new 로 새 요청을 만들고, 루트 CA로 서명한 인증서를 kmsd ca install 로 넣어 주세요.")
		return subject, true
	default:
		return "", false
	}
	add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	return subject, true
}
