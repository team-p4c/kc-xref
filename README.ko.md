# kc-xref

[English](https://github.com/team-p4c/kc-xref/blob/main/README.md)

kc-xref는 두 빌드 사이에서 macOS와 iOS 커널 확장(kext)을 diff합니다. arm64e
Kernel Collection(KC)을 바로 읽으므로 Kernel Debug Kit이 필요 없습니다. KC의
chained fixup에서 kext의 모든 포인터를 해독해 대상에 이름을 붙이고, kext를
IDA로 읽은 뒤 [Diaphora](https://github.com/joxeankoret/diaphora)로 두 빌드를
비교합니다. 자세한 내용은
[How kc-xref works](https://github.com/team-p4c/kc-xref/blob/main/docs/how-it-works.md)에
있습니다.

## 요구 사항

- Python 3.9 이상.
- `run`, `diff`, `apply`에는 IDA Pro 9가 필요하고, pseudocode에는 Hex-Rays가 필요합니다.
- `diff`에는 Diaphora 3이 필요합니다.
- [ipsw](https://github.com/blacktop/ipsw)는 IM4P 커널캐시의 압축을 풀거나 iOS KC의 심볼 이름을 얻을 때만 씁니다.

## 설치

```sh
pipx install git+https://github.com/team-p4c/kc-xref.git
```

저장소를 clone했다면 그 안에서 `python3 -m pip install .`을 실행해도 됩니다.
kc-xref는 `idat`를 `PATH`와 `/Applications/IDA*`에서 찾습니다. `--idat`와
`--diaphora` 또는 `KCXREF_IDAT`와 `KCXREF_DIAPHORA`로 `idat`와 Diaphora의
위치를 지정할 수 있습니다.

## 사용법

각 명령에 두 빌드의 커널캐시를 줍니다.

```sh
kcxref changed old/kernelcache new/kernelcache
kcxref diff old/kernelcache new/kernelcache --diaphora ~/src/diaphora -o out/ -j 4
```

`changed`는 코드나 데이터가 다른 kext를 나열합니다. `diff`는 그 kext들을
분석하거나, 두 경로 뒤에 bundle ID를 적으면 그 kext만 분석합니다. 결과로 kext마다
페이지가 연결된 `out/index.html`과 스크립트용 `out/summary.json`을 씁니다.

`diff`는 두 빌드에서 이름이 같은 모든 함수의 pseudocode를 비교합니다. 그래서
`>`를 `>=`로 바꾼 수정처럼 basic block 수가 그대로인 수정도 나타납니다.
`--bb-only`를 주면 basic block 수가 바뀐 함수만 비교합니다.

kext 하나가 실패해도 나머지는 계속 분석합니다. `diff`는 실패한 kext를 index와
`summary.json`에 표시하고 종료 코드 1로 끝납니다. 같은 명령을 다시 실행하면
입력이 바뀌지 않은 데이터베이스와 export는 그대로 쓰고 나머지만 다시 만듭니다.
`-j 4`는 IDA 작업 네 개를 동시에 실행하고, `--json`은 진행 상황을 JSON 줄로
출력합니다. `ipsw`가 `PATH`에 있으면 IM4P 커널캐시의 압축도 직접 풉니다.

| 명령 | 하는 일 |
| --- | --- |
| `changed OLD_KC NEW_KC` | 코드나 데이터가 다른 kext를 나열합니다. |
| `diff OLD_KC NEW_KC [BUNDLE_ID ...] -o DIR` | 두 빌드를 분석하고 HTML 리포트를 씁니다. |
| `plandiff OLD_KC NEW_KC BUNDLE_ID` | IDA 없이 vtable과 dispatch table 슬롯을 비교합니다. |
| `run KC BUNDLE_ID ... -o DIR` | 모든 포인터에 이름을 붙여 kext를 IDA로 읽습니다. |
| `plan BUNDLE_ID --kc KC -o PLAN` | kext 하나의 포인터와 이름을 JSON으로 씁니다. |
| `apply DATABASE --plan PLAN` | 직접 만든 IDA 데이터베이스에 plan을 적용합니다. |
| `index --db DB --build BUILD ...` | 심볼이 없는 KC를 위한 심볼 인덱스를 만듭니다. |
| `report OLD_EXPORT NEW_EXPORT -o HTML` | Diaphora export 두 개를 비교합니다. |

모든 옵션은 `kcxref COMMAND --help`로 볼 수 있습니다.

## 제한 사항

- `LC_DYLD_CHAINED_FIXUPS`가 있는 fileset KC만 읽습니다. 그보다 오래된 prelinked 커널캐시는 읽지 못합니다.
- iOS KC에는 심볼이 없습니다. 이름을 얻으려면 `kcxref index`로 인덱스를 만들고 `diff`에 `--old-index`와 `--new-index`로 넘깁니다. 인덱스 하나에 빌드가 여럿 있으면 UUID가 KC와 맞는 빌드를 쓰거나, `--old-build`와 `--new-build`로 고른 빌드를 씁니다.
- auxiliary KC는 boot KC를 가리킵니다. boot KC를 `--boot-kc`로 넘기고, `diff`에서는 `--old-boot-kc`와 `--new-boot-kc`로 넘깁니다.
- 리포트는 mangled name으로 함수를 짝짓습니다. 그래서 이름이 바뀐 함수는 삭제된 함수 하나와 추가된 함수 하나로 나타납니다.

## 개발

테스트는 `python3 -m unittest discover -s tests -t .`로 실행합니다.

## 라이선스

MIT. [LICENSE](https://github.com/team-p4c/kc-xref/blob/main/LICENSE)를 보세요.
