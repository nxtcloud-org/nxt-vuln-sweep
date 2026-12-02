# 취약점 목록

`_core/sweep index`가 생성하는 파일입니다. 직접 고치지 말고 각 폴더의 criteria.toml을 고친 뒤 다시 생성합니다.

| 폴더 | 종류 | 발표일 | 벤더 | 제목 | 제품 | CVE 수 |
|---|---|---|---|---|---|---|
| [2026-12-02_linux_kisa-72338](2026-12-02_linux_kisa-72338/README.md) | 취약점 세트 | 2026-12-02 | linux | [Linux 제품 보안 업데이트 권고](https://www.boho.or.kr/kr/bbs/view.do?searchCnd=&bbsId=B0000133&searchWrd=&menuNo=205020&pageIndex=1&categoryCode=&nttId=72338) | Linux 커널 (IPv4, SMB, ksmbd, vhost, KVM SEV-SNP) | 5 |
| [CVE-2026-99362](CVE-2026-99362/README.md) | 단일 CVE | 2026-11-19 | linux | [nfsd: preflight SEQUENCE replies before accepting a slot](https://nvd.nist.gov/vuln/detail/CVE-2026-99362) | Linux 커널 (nfsd) | 1 |
| [2026-11-18_nginx_1-31-9](2026-11-18_nginx_1-31-9/README.md) | 취약점 세트 | 2026-11-18 | nginx | [nginx-1.30.7 stable and nginx-1.31.9 mainline versions have been released](https://nginx.org/en/security_advisories.html) | nginx (open source), NGINX Plus | 10 |
| [2026-11-17_oracle_cspunov2026](2026-11-17_oracle_cspunov2026/README.md) | 취약점 세트 | 2026-11-17 | oracle | [Oracle Critical Security Patch Update Advisory - November 2026](https://www.oracle.com/security-alerts/cspunov2026.html) | Oracle Java SE, Oracle GraalVM for JDK, Oracle JavaFX, MySQL Server, MySQL Cluster, Oracle Database Server, Oracle WebLogic Server | 41 |
| [2026-11-12_postgresql_18-7](2026-11-12_postgresql_18-7/README.md) | 취약점 세트 | 2026-11-12 | postgresql | [PostgreSQL 18.7, 17.12, 16.16, 15.20, 14.25, and 19 RC 2 Released!](https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/) | PostgreSQL 서버, PostgreSQL 클라이언트 도구 | 52 |
| [CVE-2026-126837](CVE-2026-126837/README.md) | 단일 CVE | 2026-11-12 | mongodb | [Attacker able to redirect a client's database traffic to a host they control via special characters in an SRV target, bypassing the SRV parent-domain guard](https://github.com/mongodb/node-mongodb-native/security/advisories/GHSA-qmhq-mh7j-xr7c) | MongoDB Node.js Driver (npm mongodb) | 1 |
| [2026-11-11_apache_httpd-2-4-71](2026-11-11_apache_httpd-2-4-71/README.md) | 취약점 세트 | 2026-11-11 | apache | [Fixed in Apache HTTP Server 2.4.71](https://httpd.apache.org/security/vulnerabilities_24.html) | Apache HTTP Server, mod_h2 (GitHub 배포본) | 3 |
| [CVE-2026-140097](CVE-2026-140097/README.md) | 단일 CVE | 2026-11-10 | vitejs | [Remote code execution using `__vite-browser-external` virtual module](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) | Vite (npm vite), Vite+ (npm vite-plus) | 1 |
