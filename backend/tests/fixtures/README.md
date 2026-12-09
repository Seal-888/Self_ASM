# 스캐너 출력 fixture

`deploy/lab` 랩(172.30.0.10~12)을 대상으로 **실제 도구를 실행해서** 받은 출력입니다 (2026-12-09).

| 파일 | 도구 / 버전 | 명령 요지 |
|---|---|---|
| naabu.jsonl | naabu v2.8.0 | `-p 22,80,443,6379,8080,3306 -json -s c -Pn` (172.30.0.10~13) |
| nmap_lab_*.xml | nmap 7.94 | `-sT -sV -Pn -n -p <열린 포트> -oX -` |
| httpx.jsonl | httpx v1.13.1 | `-json -sc -title -server -td -nf -fr` |
| tlsx.jsonl | tlsx v1.5.2 | `-json -ve -tv -cipher -ex -ss -mm -hash sha256 -tps` |
| nuclei.jsonl | nuclei v3.11.1 + nuclei-templates@b968b57 | `-jsonl -etags intrusive,dos,fuzz -s info..critical` (request/response 필드는 `-omit-raw`와 같게 제거) |
| nmap-services.sample | nmap 7.94 | `/usr/share/nmap/nmap-services` TCP 상위 1200줄 |

**합성(synthetic) fixture**: `nuclei_panel_synthetic.jsonl`. 랩에서 관리자 패널을 재현하지 않아 nuclei 출력 형식대로 손으로 만든 샘플입니다
(panel 태그 info, 버릴 info, 깨진 줄, ip 필드 없는 critical).
