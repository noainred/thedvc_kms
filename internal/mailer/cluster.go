package mailer

import "github.com/noainred/thedvc_kms/internal/account"

// clusterText words what happened to the key nodes that work as one. It
// names them, and no address. ok is false for something there are no words
// for.
func clusterText(m account.Mail, contact, at, since string, add func(format string, args ...any)) (subject string, ok bool) {
	look := "자세한 것은 키 노드 서버에서 kmsd cluster status로 볼 수 있습니다."
	switch m.Result {
	case account.ClusterLeader:
		subject = "키 노드의 리더가 바뀌었습니다"
		if len(m.By) != 0 {
			add("%s이(가) 하던 일을 %s이(가) 넘겨받았습니다. 바뀐 때: %s", m.By[0], m.Account, at)
		} else {
			add("이제 %s이(가) 일합니다. 바뀐 때: %s", m.Account, at)
		}
		add("서비스는 계속됩니다. 끊긴 순간에 하던 작업은 되지 않았을 수 있으니 화면에서 확인하고 다시 해 주세요.")
		add("업그레이드나 점검으로 넘긴 것이 아니라면 앞의 키 노드를 살펴봐 주세요. %s", look)
	case account.ClusterAway:
		subject = "키 노드 한 대가 답하지 않습니다"
		add("%s이(가) 답하지 않습니다. 마지막으로 답한 때: %s", m.Account, since)
		add("나머지로 계속 일하고 있지만 한 대가 더 멈추면 전체가 멈춥니다. %s", look)
	case account.ClusterBehind:
		subject = "키 노드 한 대가 따라오지 못하고 있습니다"
		add("%s에 변경과 감사 기록이 밀려 있습니다. %s부터입니다.", m.Account, since)
		add("네트워크나 디스크가 느린지 살펴봐 주세요. %s", look)
	case account.ClusterHalted:
		subject = "키 노드 한 대가 멈췄습니다"
		add("%s이(가) 나머지를 더 따라갈 수 없어 스스로 멈췄습니다. 확인한 때: %s", m.Account, at)
		add("저장소가 나머지와 다르거나, 버전이 낮아 새 기록을 읽지 못할 때 이렇게 됩니다. 어긋난 채로 일하지 않게 하려는 것입니다.")
		add("나머지로 계속 일하고 있지만 한 대가 더 멈추면 전체가 멈춥니다. 이유는 그 서버에서 kmsd cluster status로 볼 수 있습니다.")
	case account.ClusterBack:
		subject = "키 노드가 다시 따라오고 있습니다"
		add("%s이(가) 돌아와 밀린 것을 모두 받았습니다. 문제가 시작된 때: %s", m.Account, since)
	case account.ClusterBegun:
		subject = "키 노드를 여러 대로 늘리기 시작했습니다"
		add("%s을(를) 여러 키 노드의 첫 번째로 정했습니다. 때: %s", m.Account, at)
		add("이유: %s", m.Reason)
		add("이제 이 노드에서 만든 참여 코드로 다른 키 노드가 들어올 수 있습니다. 들어오면 다시 알려 드립니다.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.ClusterInvited:
		subject = "키 노드 참여 코드가 만들어졌습니다"
		add("%s에서 새 키 노드 한 대가 들어올 수 있는 코드를 만들었습니다. 때: %s", m.Account, at)
		add("이유: %s", m.Reason)
		add("코드는 %s까지 한 번만 쓸 수 있습니다. 코드를 쓴 서버는 모든 변경과 감사 기록을 받게 됩니다.", since)
		add("모르는 일이라면 %s로 바로 알려 주세요. 그 키 노드를 봉인하면 코드는 바로 못 쓰게 됩니다.", contact)
	case account.ClusterJoined:
		subject = "키 노드가 추가됐습니다"
		add("%s이(가) 이 KMS의 키 노드로 들어왔습니다. 이제 모든 변경과 감사 기록을 받습니다. 때: %s", m.Account, at)
		add("키 조각은 넘어가지 않습니다. 그 노드는 보관자들이 조각을 넣어야 열립니다.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.ClusterRemoved:
		subject = "키 노드가 제외됐습니다"
		add("%s을(를) 이 KMS의 키 노드에서 뺐습니다. 이제 아무것도 받지 않습니다. 때: %s", m.Account, at)
		add("그 서버의 디스크에는 그때까지의 저장소가 암호화된 채 남아 있습니다. 다시 쓰지 않을 서버라면 디스크를 지워 주세요.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.ClusterPromoted:
		subject = "키 노드 한 대가 새로 원본이 됐습니다"
		add("다른 키 노드가 모두 답하지 않아 %s을(를) 새 원본으로 승격했습니다. 때: %s", m.Account, at)
		add("이유: %s", m.Reason)
		add("이제 이 노드 한 대로 일합니다. 다른 두 대를 새로 들여야 한 대가 멈춰도 계속됩니다.")
		add("멈췄던 키 노드를 그대로 다시 켜면 원본이 둘이 됩니다. 켜기 전에 디스크를 지우거나 네트워크에서 떼어 주세요.")
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	default:
		return "", false
	}
	return subject, true
}
