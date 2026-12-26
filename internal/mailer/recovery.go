package mailer

import "github.com/noainred/thedvc_kms/internal/account"

// standbyText words what happened to the way to the recovery server. It
// names the server as it calls itself, and no address. ok is false for
// something there are no words for.
func standbyText(m account.Mail, contact, at, since string, add func(format string, args ...any)) (subject string, ok bool) {
	server := "복구 저장 서버"
	if m.Account != "" {
		server += "(" + m.Account + ")"
	}
	keys := "이 동안에는 새 키를 만들거나 키를 바꿀 수 없습니다. 디스크가 고장 나면 그 키로 암호화한 것을 함께 잃기 때문입니다. 다른 일은 계속되고, 밀린 것은 다시 이어지면 보냅니다."
	look := "이유는 키 노드 서버에서 kmsd recovery status로 볼 수 있고 감사 로그에도 있습니다. 계속되면 하루에 한 번 알립니다."
	switch m.Result {
	case account.StandbySet, account.StandbyOff:
		if m.Result == account.StandbySet {
			subject = "복구 저장 서버가 정해졌습니다"
			add("키 노드의 모든 변경과 감사 기록을 이제 %s로 바로 보냅니다. 보내는 것은 암호화되어 있고, 키 조각이 있어야 열립니다.", server)
		} else {
			subject = "복구 저장 서버를 쓰지 않게 됐습니다"
			add("키 노드가 %s로 보내던 것을 멈췄습니다. 이제 키 노드의 디스크가 고장 나면 마지막 백업 뒤의 변경을 잃습니다.", server)
		}
		if m.Reason != "" {
			add("사유: %s", m.Reason)
		}
		if len(m.By) != 0 {
			add("승인: %s · %s", shorts(m.By), at)
		} else {
			add("때: %s", at)
		}
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.StandbyLost:
		subject = "복구 저장 서버에 보내지 못하고 있습니다"
		add("키 노드의 변경이 %s에 닿지 않습니다. %s부터입니다.", server, since)
		add("%s", keys)
		add("%s", look)
	case account.StandbyFull:
		subject = "복구 저장 서버의 디스크가 찼습니다"
		add("%s의 디스크에 남은 자리가 모자라 키 노드의 변경을 받지 못합니다. %s부터입니다.", server, since)
		add("%s", keys)
		add("디스크를 늘리거나 그 서버의 설정에서 보관 일수를 줄여 주세요. %s", look)
	case account.StandbyRefused:
		subject = "복구 저장 서버가 키 노드를 받지 않습니다"
		add("%s가 이 키 노드를 모르거나, 그 주소에 다른 서버가 있습니다. %s부터입니다.", server, since)
		add("%s", keys)
		add("그 서버를 다시 설치했거나 다른 키 노드와 이었다면 코드를 새로 만들어 다시 이어 주세요. 그런 일이 없었다면 누가 바꿨는지 확인해 주세요. %s", look)
	case account.StandbyCopy:
		subject = "복구 저장 서버에 전체 사본을 보내지 못하고 있습니다"
		add("변경은 %s에 닿지만 하루에 한 번 보내는 전체 사본이 실패하고 있습니다. %s부터입니다.", server, since)
		add("복원은 마지막 전체 사본에서 시작합니다. 오래되면 복원이 느려지고 그 서버의 디스크가 찹니다.")
		add("%s", look)
	case account.StandbyForeign:
		subject = "다른 키 노드가 이 키 노드의 이름으로 보내고 있습니다"
		add("%s에 이 키 노드와 같은 인증서를 쓰는 다른 키 노드가 변경을 보내고 있습니다. 그래서 이 키 노드는 보내기를 멈췄습니다. 확인한 때: %s", server, at)
		add("키 노드의 디스크나 가상 머신을 복제해 다른 곳에서 켰을 때, 또는 이 키 노드를 오래전 상태로 되돌렸을 때 생기는 일입니다. 그런 일이 없었다면 침해를 의심해 주세요.")
		add("둘 가운데 하나를 끄고, 남는 키 노드에서 복구 저장 서버를 다시 이어 주세요. 그때까지 새 키를 만들 수 없습니다.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.StandbyBack:
		subject = "복구 저장 서버에 다시 보내고 있습니다"
		add("밀렸던 변경을 모두 %s에 보냈습니다. 새 키도 다시 만들 수 있습니다. 끊겼던 때: %s", server, since)
	case account.StandbyBehind:
		subject = "키 노드가 이전 상태로 되돌려진 것으로 보입니다"
		add("%s에는 이 키 노드에 없는 변경이나 감사 기록이 있습니다. 확인한 때: %s", server, at)
		add("키 노드의 디스크나 가상 머신을 이전 시점으로 되돌리거나 감사 로그를 잘라 내면 생기는 일입니다. 그 뒤에 잠근 계정이나 바꾼 비밀번호, 만든 키가 없던 일이 됐을 수 있습니다.")
		add("키를 만드는 순간에 키 노드가 갑자기 꺼졌을 때도 한 번 나올 수 있습니다. 그때는 만들던 키가 양쪽에서 한쪽에만 있는 것이라 다시 만들면 됩니다.")
		add("없어진 것은 복구 저장 서버에 그대로 있습니다. 키 노드는 지금 상태에서 다시 보내기 시작했습니다.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.StandbyLess:
		subject = "복구 저장 서버에서 받은 기록이 없어졌습니다"
		add("%s에 디스크에 적었다고 답한 변경이나 감사 기록이 없습니다. 확인한 때: %s", server, at)
		add("그 서버의 디스크가 고장 났거나, 디스크나 가상 머신을 이전 시점으로 되돌렸거나, 누가 파일을 지웠을 때 생기는 일입니다.")
		add("키 노드에는 모두 있습니다. 새 흐름과 전체 사본을 다시 보내기 시작했습니다.")
		add("그런 일이 없었다면 그 서버를 살펴보고 %s로 바로 알려 주세요.", contact)
	default:
		return "", false
	}
	return subject, true
}
