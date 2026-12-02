# 수집기 (scan_linux.sh, scan_windows.ps1)

대상 서버 안에서 실행되는 수집 스크립트입니다. 취약점과 무관하게 같은 스크립트를 쓰고, 판정은 `vsweep/`가 취약점 폴더의 기준표로 합니다.

| 파일 | 실행 환경 | 실행 경로 |
|---|---|---|
| scan_linux.sh | bash, root (Amazon Linux 2/2023, RHEL/CentOS 7 이상, Rocky, Ubuntu) | `run_ssm.sh`(AWS-RunShellScript), `run_bastion.sh`(sudo) |
| scan_windows.ps1 | Windows PowerShell 5.1, SYSTEM | `run_ssm.sh`(AWS-RunPowerShellScript) |

## 지켜야 할 것

- 읽기 전용입니다. 설치, 파일 쓰기, 설정 변경, 서비스 재기동을 넣지 않습니다.
- 실행해도 되는 명령은 조회와 버전 출력뿐입니다. 예: `java -version`, `mysqld --version`, `opatch lspatches`, `docker ps`
- nginx 바이너리는 실행하지 않습니다. `nginx -t`, `nginx -T`는 설정 검사 중에 로그 파일과 임시 디렉터리를 만들 수 있습니다. 버전과 configure 인자는 바이너리 내장 문자열(`grep -a`)로 읽습니다.
- 설정 파일은 지시어 사용 여부(0/1)만 출력합니다. 호스트명, upstream 주소, 인증서 경로 같은 값은 출력하지 않습니다.
- CPU, I/O 우선순위를 최저로 낮추고 시작합니다. Linux는 `renice`, `ionice`, Windows는 Idle입니다.
- 출력은 SSM API 한도인 24,000자 안에 들어가야 합니다. 그래서 항목별로 줄 수 상한을 두었고, 넘치면 `TRUNC` 줄을 남깁니다.
- 프로세스 실행 인자에서는 jar 이름, `catalina.base` 같은 식별 정보만 남깁니다. pass, secret, token, key가 들어간 값은 버립니다.
- 마지막 줄은 반드시 `END`입니다. 러너는 이 줄로 끝까지 실행됐는지 판단합니다.
- 수집 항목을 바꾸면 `META collector` 버전 문자열을 올립니다.

## 출력 형식

한 줄이 레코드 하나이고 탭으로 구분합니다. 첫 필드가 레코드 종류입니다.

| 종류 | 필드 | 설명 |
|---|---|---|
| META | 키, 값 | collector, host, os, os_id(Linux, `ID-VERSION_ID`), arch, cpu, avx512vbmi(Linux만), sctp(Linux, 커널 모듈 loaded/builtin/blocked) |
| PKG | 패키지명, 버전 | rpm/dpkg 또는 Windows Uninstall 레지스트리에서 이름이 jdk, jre, java, corretto, mysql, mariadb, oracle, nginx, openresty 등과 맞는 것 |
| PROC | pid, 사용자, comm, exe, 위치, release 정보, 식별 힌트, stale 표시 | libjvm.so/jvm.dll을 올린 모든 프로세스와 mysqld, mariadbd, tnslsnr, ora_pmon_*. 위치는 host 또는 컨테이너 cgroup. stale은 JDK 교체 후 미재기동(libjvm deleted) |
| SVC | 서비스명, 상태, exe | Windows 서비스 중 Java, Tomcat, MySQL, Oracle 계열 |
| PROCRUN | 서비스명, jvm.dll 경로, release 정보 | Windows procrun(Tomcat 등) 서비스의 JVM 설정 |
| OHOME | Oracle Home 경로, 소유자 | oraInventory, oratab, 레지스트리에 등록된 Home |
| OREG | Oracle Home, distribution 속성 | Home의 inventory/registry.xml (WebLogic, FMW 버전) |
| OPATCH | Oracle Home, 출력 줄 | `opatch lspatches`, 오래된 OPatch는 `lsinventory` 요약 |
| DOCKER | ps, 컨테이너명, 이미지, 상태 | 실행 중 컨테이너 |
| JAVA | 위치(host/image), 경로, release 정보, 버전 출력 | 디스크에서 찾은 java 바이너리. image는 컨테이너 이미지 레이어(실행하지 않고 release 파일만 읽음) |
| MYSQL | 위치, 경로, 버전 출력 | mysqld, mariadbd, mysql, mysqlsh |
| FILE | 위치, 경로 | weblogic.jar, helidon-*.jar, ords.war, VBoxManage |
| NGINX | 위치, 경로, 버전 문자열, 모듈, 실행, stale, 컨테이너 패키지 | 실행 중 nginx 계열 master 프로세스(위치 host 또는 `<런타임>:<컨테이너 ID 12자리>`)와 디스크의 nginx, openresty, angie 바이너리(위치 host/image). 버전 문자열 예: `nginx/1.24.0`, `openresty/1.25.3.2`, `nginx-plus-r35`. 모듈은 configure 인자 중 `--with-http_v2_module`, `--with-mail` 등. stale은 바이너리 교체 후 미재기동(exe deleted). 컨테이너 패키지는 컨테이너 안 dpkg/apk의 nginx 버전(`dpkg:1.27.3-1~bookworm`) |
| NGXCONF | 위치, pid, 메인 설정 경로, 파일 수, 지시어 사용 여부 | master 프로세스의 설정(include를 따라감, 최대 300개, 컨테이너는 `/proc/<pid>/root`로 읽음). 예: `http2=1 quic=0 ssl=1 resolver=1 mail=0 ...`. Linux만 |
| NGXCTL | 위치, pid, 종류, exe | 같은 컨테이너의 ingress 컨트롤러 프로세스(`ingress-nginx`, `f5-nginx-ingress`) |
| SW | 제품 키, 위치, 경로, 버전, 실행, stale, 패키지, 플래그 | 범용 소프트웨어 레코드. 판정은 `_core/vsweep/software.py`와 criteria `[software.<제품 키>]`가 한다. 실행 중 레코드(pid)와 디스크 레코드는 판정기가 경로로 합친다. 실행은 `pid N`(커널은 `running`). 패키지는 컨테이너 안 패키지 버전(`dpkg:1.27.3-1`) 또는 수집기가 찾은 호스트 패키지(`rpm:kernel=5.14.0-570.el9`)
| | | - `postgresql`: postgres 서버 바이너리. 실행 중이면 부모(postmaster) 프로세스만. 플래그 `plperl`, `pltcl`, `dblink`, `dict_int`(같은 설치의 확장 라이브러리 파일 존재 여부) |
| | | - `postgresql-client`: pg_dump, psql. 실행 여부는 보지 않음 |
| | | - `httpd`: httpd, apache2. 실행 중이면 부모 프로세스만. 플래그 `mods`(프로세스 메모리에 올라온 mod_*.so 목록), `h2`(Protocols에 h2/h2c), `md_conf`(MDomain 계열 지시어), `vhost_alias_conf`(VirtualDocumentRoot 계열), `files`(읽은 설정 파일 수) |
| | | - `npm-mongodb`: Node.js 앱의 `node_modules/mongodb/package.json`. 실행 중 node 프로세스의 작업 폴더와 스크립트 경로에서 위로 6단계까지 찾음 |
| | | - `npm-vite`, `npm-vite-plus`: `node_modules/vite/package.json`(name이 vite일 때만), `node_modules/vite-plus/package.json`. 실행 중 레코드는 스크립트가 `node_modules/.bin/vite` 또는 `node_modules/vite/` 아래인 node 프로세스(vite-plus의 `vp dev`는 하위 프로세스가 `node_modules/vite/dist/vite/bin/vite.js`를 실행하고, 그 `node_modules/vite`는 `@voidzero-dev/vite-plus-core`라 vite-plus 버전을 씀). pnpm 링크는 풀어서 디스크 경로와 맞춤. 플래그 `dev_exposed`(dev server이면서 loopback 밖 주소에서 수신. 판정 조건), `vite_dev`, `mode`(dev, build, preview, optimize), `host_arg`(명령행 `--host`), `listen`, `exposed`, `ports`. 리스닝 주소는 프로세스 소켓 inode를 `/proc/<pid>/net/tcp*`와 대조(Windows는 `Get-NetTCPConnection`). 읽지 못하면 `dev_exposed`를 비움(조건 미확인) |
| | | - `linux-kernel`: 실행 중인 커널(`uname -r`) 한 줄. 패키지는 그 커널의 패키지 이름과 버전(rpm은 `-core`, `-64k`, `-debug`를 뗀 이름, dpkg는 Source에서 `-signed`와 아키텍처 접미어를 뗀 소스 패키지 이름. 예: `dpkg:linux-aws-5.15=5.15.0-1084.91~20.04.1`). 플래그 `nfsd`(커널 스레드 nfsd 동작), `nfs4_1`(`/proc/fs/nfsd/versions`에 +4.1 또는 +4.2, 읽지 못하면 없음), `nfsd_mod`(모듈 로드), `listen2049`(2049/tcp 수신), `exports`(`/etc/exports`에 공유 항목, 내용은 출력하지 않음), `boot_enabled`(nfs-server 부팅 시 시작), `installed`(같은 패키지의 설치된 버전 목록, 최대 10개). 하위 시스템 사용 여부(2026.12.2): `cifs`(SMB 클라이언트 마운트), `smb1`(그중 `vers=1.0` 마운트. 수집기의 마운트 네임스페이스 기준), `ksmbd`(커널 SMB 서버 수신 스레드 `ksmbd-<인터페이스>`), `ksmbd_mod`, `vhost`(`/dev/vhost-net`, `/dev/vhost-vsock`을 연 프로세스), `vhost_mod`, `kvm`(`/dev/kvm`을 연 프로세스), `sev_snp`(`/sys/module/kvm_amd/parameters/sev_snp`가 Y), `tun`(`/dev/net/tun`을 연 프로세스). 프로세스가 연 장치는 `/proc/<pid>/fd` 링크 대상만 본다 |
| | | 같은 경로에 실행 중 레코드가 여럿이면 판정기가 0/1 플래그를 OR로 합친다(하나라도 해당하면 해당) |
| | | 버전은 바이너리 내장 문자열(`PostgreSQL 16.4 ... on`, `pg_dump (PostgreSQL) 16.4`, `Apache/2.4.58`)로 읽고 실행하지 않는다. Windows는 파일 ProductVersion. 커널은 `uname -r`과 패키지 조회(`rpm -qa`, `dpkg-query`) |
| TRUNC | 종류, 위치, 전체 개수 | 상한 초과로 생략된 항목 |
| END | 소요 시간 | 완료 표시 |

## 탐지 대상을 늘릴 때

1. Linux는 FIND 구간의 `-path`, `-name` 패턴을, Windows는 `$names` 목록을 늘립니다.
2. 버전을 읽는 방법을 정합니다. 바이너리 버전 출력, 패키지 버전, 매니페스트 파일 등이 있습니다. 레코드 종류가 새로 필요하면 위 표에 추가합니다.
3. 새 레코드를 판정하는 코드를 `_core/vsweep/products.py`와 `_core/vsweep/judge.py`에 추가합니다.
   - criteria.toml의 제품 섹션 이름(예: `[nginx]`)을 정하고, `judge.py`의 `RECORD_SCOPE`에 새 레코드 종류를 그 섹션으로 등록합니다. 섹션이 없는 공지에서는 그 레코드를 판정하지 않습니다.
   - 버전 범위와 사용 조건 플래그만으로 판정할 수 있는 제품은 새 레코드 종류 대신 `SW` 레코드에 제품 키를 추가합니다.
     - 수집기: `sw_ver`에 버전 읽는 방법, 실행 중 구간과 FIND 구간에 탐지 패턴을 추가합니다(Windows도 같이).
     - 판정기는 고칠 필요가 없습니다. 기준표에 `[software.<제품 키>]`와 [[cves]]의 `sw`, `range`, `fixed`, `cond`를 씁니다.
4. 스캔 시간과 출력 길이가 늘지 않았는지 시범 서버 1대에서 확인합니다.
