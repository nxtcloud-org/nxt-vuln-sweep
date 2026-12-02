# AGENTS.md (2026-12-02_linux_kisa-72338)

이 폴더의 취약점을 다루는 에이전트 지침입니다. 리포 루트 [AGENTS.md](../AGENTS.md)의 절대 규칙이 항상 먼저이고, 이 문서는 이 취약점에만 해당하는 내용을 더합니다. 둘이 충돌하면 루트 규칙을 따르고 사용자에게 알립니다.

- 사람용 요약: [README.md](README.md)
- 판정 기준표: [criteria.toml](criteria.toml)
- 작업 브랜치: `set/2026-12-02_linux_kisa-72338`

## 이 취약점

- KISA "Linux 제품 보안 업데이트 권고"(2026-12-02)에 묶인 커널 CVE 6건 중 5건을 판정합니다. 기준은 각 CVE 레코드(CNA kernel.org)입니다.
  - CVE-2026-99999 IPv4 체크섬 처리(조건 없음), CVE-2026-89633 SMB1 클라이언트, CVE-2026-99083 ksmbd, CVE-2026-74580 vhost, CVE-2026-53360 KVM SEV-SNP
  - CVE-2026-98232 SCSI CDL은 조작한 USB 저장장치를 물리적으로 연결해야 해서 검토 후 뺐습니다(README "점검에서 뺀 CVE").
- 판정기가 다루는 제품: criteria `[software.linux-kernel]`(실행 중인 커널)
- 수집기
  - SW `linux-kernel` 레코드(수집기 2026.12.2, core 브랜치 `core/kernel-subsys`)
  - 실행 중 커널과 그 패키지, 같은 패키지의 설치 버전, 하위 시스템 사용 플래그(`smb1`, `ksmbd`, `vhost`, `sev_snp`, 참고용 `cifs`, `kvm`, `tun`)를 남깁니다.
  - `min_collector = "2026.12.2"`. 그보다 오래된 결과는 judge가 재수집 대상으로 알립니다.
- Windows 서버는 대상이 아닙니다. 커널 레코드가 없어 해당 없음으로 나옵니다.

## 점검 절차

```bash
V=2026-12-02_linux_kisa-72338; C=<고객>
_core/sweep init $C
_core/sweep inventory $C $V
_core/sweep ssm $C $V linux <시범 1대>
_core/sweep ssm $C $V linux @targets_linux.txt
_core/sweep judge $C $V
_core/sweep notes $C $V
_core/sweep export $C $V
```

- Windows 수집은 이 세트 판정에 쓰지 않습니다. 서버 전체 현황이 필요할 때만 돌립니다.
- 시범 서버에서 `SW linux-kernel` 줄의 플래그가 모두 나왔는지, 소요 시간이 이전 수집과 비슷한지 봅니다. 프로세스 장치 탐지(`/proc/<pid>/fd`)는 30초 제한이 있습니다.

### 단계별 추가 확인

자산 조회 후
- metal 인스턴스(`*.metal`)를 따로 적습니다. vhost, KVM, SEV-SNP 조건은 VM을 실행하는 호스트에서만 나옵니다.
- EKS 노드, ECS 컨테이너 인스턴스는 EC2로 점검됩니다. Fargate 작업은 수집기가 보지 못하므로 필요하면 `[[extra_unscanned]]`에 적습니다.
- 445/tcp 인바운드를 허용하는 보안 그룹이 EC2에 붙어 있으면 적어 둡니다(ksmbd 서버 노출 판단용, describe만).

수집 후 (`hosts/<id>.tsv`의 `SW linux-kernel` 줄)
- 패키지 필드가 비어 있으면 실행 중 커널의 패키지를 찾지 못한 것입니다. 판정기는 소스 빌드로 보고 버전 번호로만 판정합니다. RHEL, Ubuntu 커널이면 사람이 확인합니다.
- `smb1=1`: SMB1 마운트입니다. 마운트 대상 서버가 무엇인지는 수집하지 않으므로 고객에게 확인합니다.
- `cifs=1`, `smb1=0`: SMB2 이상 마운트라 CVE-2026-89633 조건에 해당하지 않습니다. 비고에만 나옵니다.
- `ksmbd_mod=1`, `ksmbd=0`: 모듈만 로드되고 서버는 꺼져 있습니다.
- `tun=1`, `kvm=1`: VM 호스트나 VPN 서버입니다. CVE-2026-99999의 CNA 시나리오(게스트 VM이 TAP으로 호스트 공격)에 가까운 서버라 보고서에 따로 적습니다.

## 판정 검토 포인트

- 우선순위
  - P1: 영향 버전 커널이고 배포판 수정 커널이 나왔는데 적용하지 않았거나 직접 빌드한 커널. CVE-2026-99999에 조건이 없어 대부분의 미갱신 서버가 P1입니다.
  - P2: 배포판 수정 커널을 아직 확인하지 못했습니다. 기준표에 없는 배포판(Rocky, Alma, Oracle Linux, CentOS 등)과 Ubuntu needed 패키지가 여기에 나옵니다.
  - P3: CVE-2026-99999는 수정됐고 남은 CVE의 조건이 없습니다.
- 비고의 "조건 해당"에 CVE-2026-89633, 99083, 74580, 53360이 있으면 해당 기능을 실제로 쓰는 서버입니다. key_findings에 따로 적습니다.
- RHEL 9는 스트림별 `branch` 항목과 마지막 `branch` 없는 항목으로 판정합니다. 9.6 같은 EUS 서버는 `rhel-9.6` 항목이 먼저 맞습니다. 비고의 수정 패키지 버전이 서버의 스트림과 다르면(예: 570 서버에 741 버전) 스트림을 올려야 한다는 뜻입니다.
- Amazon Linux 2의 4.14(Core)와 5.4는 CVE-2026-89633이 Pending Fix라 항목이 없습니다. SMB1 마운트가 있으면 이 CVE는 비고에 "배포판 수정 확인 필요"로 남습니다(다른 CVE의 수정 커널이 나와 있으면 서버는 P1).
- Oracle Linux UEK(`kernel-uek`)는 Oracle 공지로 따로 확인합니다.
- 비고의 `설치된 상위 버전 ...은 수정 버전 이상(재부팅하면 적용)`은 수정 커널을 설치하고 재부팅만 남은 서버입니다. 권고에 재부팅을 적습니다.

## 보고 문안 가이드 (notes.toml)

key_findings에 넣을 것
- P1, P2 서버 수와 배포판별 분포. 실행 중 커널과 배포판 수정 커널 버전
- 조건이 해당한 서버: SMB1 마운트(CVE-2026-89633), ksmbd 동작(CVE-2026-99083), VM 호스트(vhost, SEV-SNP, `kvm`, `tun`)
- 수정 커널을 설치했지만 재부팅하지 않은 서버
- SMB1 마운트, ksmbd, VM 호스트가 없으면 "CVE-2026-99999 외 4건은 해당 기능을 쓰는 서버 없음"을 한 줄로

recommendations에 넣을 것
- 배포판 수정 커널을 적용하고 재부팅합니다. 배포판별 수정판 출시 여부를 날짜와 함께 적습니다.
- SMB1 마운트가 있으면 SMB2 이상으로 바꾸도록 권고합니다(Red Hat 완화책).
- VM 호스트에는 Red Hat 완화책(virtio-net `csum=off`, vhost 모듈 차단, SEV-SNP 비활성화)을 참고로 적습니다. 결정은 고객이 합니다.

쓰지 말아야 할 표현
- "실제 악용 중"이라고 단정하지 않습니다. CISA KEV에는 없고, Red Hat 설명에만 KEV 언급이 있습니다(2026-12-02). 쓰려면 "Red Hat은 악용 사례로 추적"처럼 출처를 밝힙니다.
- CVE-2026-99999를 "원격 공격"으로 쓰지 않습니다. CNA 평가는 AV:L(로컬 또는 게스트 VM)입니다.
- CVE-2026-98232를 점검 결과에 넣지 않습니다. 고객이 물으면 물리 USB 연결이 필요해 점검 대상에서 뺐다고 답합니다.

## 기준표 갱신 (원문이 바뀔 때)

- CVE 레코드
  - `https://cveawg.mitre.org/api/cve/<CVE-ID>`는 curl 기본 요청으로 받아집니다. `containers.cna.affected[]`의 버전 항목(`unaffected`, `lessThanOrEqual: 6.12.*`)이 계열별 수정 버전이고, `affected` 시작 버전이 여럿이면 `ranges`를 고칩니다.
  - 같은 내용이 `https://git.kernel.org/pub/scm/linux/security/vulns.git/plain/cve/published/2026/<CVE-ID>.dyad`에 `시작버전:커밋:수정버전:커밋` 줄로 있습니다.
  - `containers.cna.metrics`에 CVSS와 평가 근거(scenarios)가 있습니다.
- 배포판 수정 버전은 criteria.toml의 `distro_fixed` 배열(한 줄 한 항목)에 고칩니다. 출처와 옮긴 규칙은 그 위 주석에 있습니다.
  - Amazon Linux: `https://explore.alas.aws.amazon.com/<CVE-ID>.html`의 Affected Packages 표. 버전은 각 공지(`https://alas.aws.amazon.com/AL2/ALAS2KERNEL-5.10-2026-138.html` 등)의 x86_64 패키지에서 옮깁니다. Pending Fix가 Fixed로 바뀌면 추가합니다.
  - Red Hat: `https://access.redhat.com/hydra/rest/securitydata/cve/<CVE-ID>.json`의 `affected_release`(advisory, package, cpe)와 `package_state`
  - Ubuntu: `https://ubuntu.com/security/cves/<CVE-ID>.json`의 `packages[].statuses[]`. 응답이 수 MB이고 504가 자주 나므로 `--max-time 300`으로 다시 시도합니다.
  - Debian: `https://security-tracker.debian.org/tracker/<CVE-ID>`의 fixed version 표
- CVE-2026-98232는 기준표에 넣지 않습니다. 온프레미스 물리 서버를 점검할 때만 다시 검토합니다.
- 고친 뒤 `revision`을 확인 날짜로 바꾸고 README의 배포판 표도 고칩니다. `_core/sweep index`로 색인을 갱신합니다.

## 하지 말 것

- 커널 업데이트, 재부팅, 모듈 언로드, 마운트 해제, ksmbd 중지를 하지 않습니다. 권고로만 씁니다.
- 마운트 대상 서버 주소와 공유 이름(`/proc/mounts` 내용)을 결과 폴더 밖으로 옮기거나 이 리포에 쓰지 않습니다. 수집기는 마운트 내용을 출력하지 않습니다.
- `/dev/vhost-*`, `/dev/kvm`, `/dev/net/tun`을 직접 열지 않고, `modprobe`, `rmmod` 같은 모듈 조작 명령을 실행하지 않습니다.
- 취약점 재현(조작한 SMB 응답, 패킷 전송)을 하지 않습니다.
- 2차 출처의 버전, 조건을 criteria.toml에 넣지 않습니다. KISA 표 값도 CVE 레코드와 대조한 뒤에만 씁니다.
- 이 폴더 파일에 고객명, 서버명, 점검 결과 수치를 쓰지 않습니다.
