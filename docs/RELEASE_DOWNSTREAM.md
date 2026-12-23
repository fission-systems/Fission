# 릴리스 하위 배포 운영 가이드

Fission 정식 릴리스가 발행되면 [Release downstream](https://github.com/fission-systems/Fission/blob/main/.github/workflows/release-downstream.yml)
워크플로가 그 릴리스를 Fission Systems의 배포·개발자 도구 저장소에 넘기고, 각 대상의
결과를 한 실행의 Summary에 모아 보여 줍니다. 릴리스 자체의 게이트와 발행 절차는
[Release checklist](RELEASE.md)와 [CI and release gates](CI_RELEASE_GATES.md)가 그대로
담당하며, 이 워크플로는 그 뒤에서만 동작합니다.

## 흐름

```text
Release Tag (CI green)        L0/L1 확인 → L2 E2E → L3 패키지 → publish (릴리스 공개)
        │  publish 작업이 release.json을 release-identity 아티팩트로 올림
        ▼  workflow_run (성공한 실행만)
Release downstream
  plan    release.json ↔ 첨부된 release.json ↔ 태그가 가리키는 커밋 ↔ 릴리스 상태(draft/prerelease) 확인
          대상별로 실행/건너뜀과 그 이유를 결정 (scripts/release/downstream.py)
  deploy  대상마다 병렬: 그 저장소 하나에만 유효한 App 토큰 → workflow_dispatch → 실행을 찾아 완료까지 대기
  report  계획과 결과를 표 하나로 Summary에 기록, 실패한 대상의 재시도 입력을 안내
```

하위 배포 실패는 코어 릴리스 실패가 아닙니다. 별도 워크플로이므로 `Release Tag` 실행은
초록으로 남고, 실패한 대상만 다시 실행합니다. 아무것도 다시 빌드하지 않습니다.

## 대상

| 대상 | 저장소 / 워크플로 | 하는 일 | 쓰기 |
|---|---|---|---|
| `studio` | `studio` / `deploy.yml` | 릴리스 태그의 SHA로 WASM을 빌드(`studio-pages.yml` 재사용)하고 테스트한 뒤 `/`에 배포. main 빌드는 `/nightly/`(검색 제외)에 함께 배포 | Pages |
| `homebrew` | `homebrew-tap` / `update-formula.yml` | 릴리스에 첨부된 `fission-cli.rb`의 체크섬·버전·URL별 SHA-256 확인 → macOS·Linux에서 설치와 `brew test` → 커밋 | `Formula/` |
| `homepage` | `fission-systems.github.io` / `release-info.yml` | 4개 언어 페이지의 생성 영역(버전, 날짜, 릴리스 노트, 다운로드 링크)과 schema.org `softwareVersion` 갱신, 링크 확인 | 생성 영역만 |
| `profile` | `.github` / `profile-release.yml` | 조직 프로필의 생성 영역(현재 릴리스 줄) 갱신과 링크 확인. 버전 배지는 shields.io 동적 배지 | 생성 영역만 |
| `vscode` | `vscode-fission` / `ci.yml` | 플랫폼별 설치, 확장이 쓰는 CLI 호출(`list`, `decomp`, `mcp`) 호환성, VSIX 빌드, 확장 호스트 테스트 | 없음 |
| `setup-action` | `setup-fission` / `test.yml` | 모든 지원 OS에서 지정 버전과 `latest` 설치, `SHA256SUMS` 교차 확인, 신원(`--version`의 태그·커밋) 확인 | 없음 |
| `integrations` | `fission-integrations` / `release.yml` | 릴리스의 `fission_cli`로 Claude Code·Codex·Cursor·OpenCode·Orca 통합의 스킬 사본(`fission_cli skill`)과 플러그인 버전을 다시 만들고(`scripts/sync.py`), 3개 OS에서 매니페스트·MCP 핸드셰이크 테스트 → 커밋 | `FISSION_VERSION`, 생성 파일 |
| `orca` | `orca-fission` / `mirror.yml` | `fission-integrations` main이 새 플러그인 버전을 담을 때까지(최대 30분) 기다렸다가 `integrations/orca`를 저장소 루트로 미러링하고 `vX.Y.Z` 태그(Orca 커뮤니티 카탈로그가 읽음) | 미러 파일, 태그 |
| `scoop` | `scoop-bucket` / `update.yml` | 릴리스에 첨부된 `fission-cli.scoop.json`의 버전·URL·해시를 태그와 `SHA256SUMS`로 확인 → Windows에서 Scoop 설치와 `--version` 신원 확인 → 커밋 | `bucket/fission-cli.json` |
| `asdf` | `asdf-fission` / `test.yml` | asdf 플러그인으로 4개 호스트(Linux x86-64·arm64, macOS arm64·x86-64)에 설치 | 없음 |
| `mcp-registry` | `fission-mcp-registry` / `publish.yml` | 릴리스의 `fission-mcp.mcpb`를 `SHA256SUMS`로 확인하고 `server.json`을 만들어 공식 MCP Registry에 `io.github.fission-systems/fission`으로 게시(GitHub OIDC, 저장된 자격 증명 없음) → 게시된 버전 확인 | Registry 항목 |
| `npm` | `npm-fission` / `publish.yml` | 릴리스 아카이브를 `SHA256SUMS`로 확인해 `@fission-systems/cli`와 플랫폼 패키지 5개를 만들고, macOS·Linux(x86-64·arm64)와 Windows에서 설치해 `--version`과 MCP 응답을 확인한 뒤 게시(npm Trusted Publishing, 저장된 토큰 없음) | npm 패키지 |

`npm`: npm은 새 버전을 검사한 뒤에야 레지스트리에 보여 줍니다(보통 5분, 길게는 15분 이상). 그래서
`npm-fission`은 플랫폼 패키지 5개가 보인 뒤에 `@fission-systems/cli`를 게시하며, 이 실행은 그만큼 더 걸립니다.
게시 직후 검사가 끝나기 전에 이 대상을 다시 실행하면 같은 버전을 다시 올리려다 실패할 수 있으니, 잠시 뒤에 실행합니다.

`vscode`, `setup-action`, `asdf`는 검증만 합니다. 확장이나 Action 자체를 바꿔야 할 때만 그
저장소에서 사람이 새 버전을 냅니다.

모든 대상 워크플로는 같은 입력을 받습니다: `tag`, `sha`, `dry_run`, `request_id`,
`latest`(이 태그가 최신 정식 릴리스인지). 실행 이름은
`release <tag>[ (dry-run)] [<request_id>]`이며, 오케스트레이터는 이 이름으로 자기가
시작한 실행을 찾습니다.

릴리스 확인은 대상마다 따로 쓰지 않고 재사용 워크플로
[`release-identity.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/release-identity.yml)
하나로 합니다. 태그 해석(비어 있으면 최신), draft 거부, 첨부된 `release.json`과 태그
커밋 일치, `sha` 일치를 확인하고, 최신을 따르는 대상(`follow_latest`)에는 프리릴리스와
더 이상 최신이 아닌 태그를 `proceed=false`로 돌려줍니다(`allow_rollback`이면 허용).
출력: `proceed`, `tag`, `sha`, `date`, `latest`, `prerelease`.

## 판단 규칙

| 상황 | 최신 추적 대상 (`studio`, `homebrew`, `homepage`, `profile`, `integrations`, `orca`, `scoop`, `mcp-registry`, `npm`) | 검증 대상 (`vscode`, `setup-action`, `asdf`) |
|---|---|---|
| 최신 정식 릴리스 | 실행 | 실행 |
| 프리릴리스 (`v1.3.0-rc.1`) | 건너뜀 | 실행 (명시 버전만) |
| 최신이 아닌 이전 릴리스 | 건너뜀 (`stale`) | 실행 |
| 이미 반영됨 | 건너뜀 (`force`로 재실행) | 같은 태그의 성공한 비 dry-run 실행이 있으면 건너뜀 |

이미 반영됐는지는 읽기만 해서 확인합니다: tap의 formula 버전, 홈페이지 4개 페이지의
`data-fission-release`, 프로필의 `<!-- fission-release:begin <tag> -->`, studio의
`/build.json`에 기록된 릴리스 SHA, `fission-integrations`의 `FISSION_VERSION`,
`orca-fission`의 `orca-plugin.json` 버전, Scoop 버킷 매니페스트의 버전, MCP Registry가 그
버전으로 이 릴리스의 `fission-mcp.mcpb`를 가리키는지.

오래된 작업이 최신 배포를 덮어쓰지 않도록 세 겹으로 막습니다.

1. plan이 최신 추적 대상을 최신 정식 릴리스에만 보냅니다.
2. 대상별 `concurrency` 그룹(`release-downstream-<target>`)이 한 번에 하나만 실행하고,
   대기 중인 이전 실행은 더 새 실행으로 대체됩니다.
3. 각 대상 워크플로가 실행 시점에 다시 확인합니다: 지금도 최신 릴리스인지, 현재
   배포된 버전보다 뒤로 가지 않는지.

## 자격 증명 설정 (최초 1회, 조직 관리자)

저장소 간 호출에는 GitHub App 하나를 씁니다. 개인 액세스 토큰은 쓰지 않습니다.

1. **App 생성**: Organization settings → Developer settings → GitHub Apps → New GitHub App.
   - 이름: 예) `fission-release-downstream`. Homepage URL은 저장소 주소면 충분합니다.
   - Webhook: 끕니다(Active 해제).
   - Repository permissions: **Actions: Read and write** 하나만. (Metadata: Read-only는 자동)
   - Organization/Account permissions: 없음.
   - Where can this GitHub App be installed: Only on this account.
2. **설치**: App 페이지 → Install App → fission-systems → *Only select repositories*로
   `studio`, `homebrew-tap`, `fission-systems.github.io`, `.github`, `vscode-fission`,
   `setup-fission`, `fission-integrations`, `orca-fission`, `scoop-bucket`, `asdf-fission`,
   `fission-mcp-registry`, `npm-fission` 열두 개만 선택합니다. Fission 저장소에는 설치하지 않습니다.
3. **Client ID**: App 설정의 Client ID를 Fission 저장소 변수로 등록합니다.
   ```bash
   gh variable set FISSION_RELEASE_APP_CLIENT_ID -R fission-systems/Fission --body '<Client ID>'
   ```
4. **개인 키**: App 설정 → Generate a private key로 받은 `.pem`을 환경 시크릿으로
   등록하고, 로컬 파일은 지웁니다.
   ```bash
   gh api -X PUT repos/fission-systems/Fission/environments/release-downstream \
     -F 'deployment_branch_policy[protected_branches]=true' -F 'deployment_branch_policy[custom_branch_policies]=false'
   gh secret set FISSION_RELEASE_APP_PRIVATE_KEY -R fission-systems/Fission --env release-downstream < key.pem
   rm key.pem
   ```
   환경 시크릿이므로 `deploy` 작업(환경 `release-downstream`, 보호된 `main`에서만)만 키를
   읽습니다. 토큰은 작업마다 대상 저장소 하나, `actions: write` 하나로 다시 좁혀
   발급되고 작업이 끝나면 만료됩니다.

변수가 없으면 plan은 릴리스 신원을 확인한 뒤 모든 대상을 `not configured`로 보고하고
성공으로 끝납니다(경고 표시). 변수는 있는데 키가 없으면 `deploy`가 토큰 단계에서 실패합니다.

각 대상 저장소는 자기 `GITHUB_TOKEN`(`contents: write` 또는 `pages: write`)으로만 씁니다.
`main`에 브랜치 보호를 추가하면 봇 커밋이 막히므로, 그때는 해당 워크플로를 PR 방식으로
바꾸거나 `github-actions[bot]`을 우회 목록에 넣는 결정을 별도로 해야 합니다.

### VS Code Marketplace (선택)

지금은 확장을 자동 발행하지 않습니다. 발행하려면 `vscode-fission`에
`VSCE_PAT`(Azure DevOps PAT, Marketplace *Manage* 범위, publisher `fission-systems`)와
필요하면 `OVSX_PAT`(Open VSX)를 시크릿으로 두고, 확장 버전을 올리는 PR과 함께 발행
워크플로를 추가합니다. 자세한 내용은 그 저장소의 README에 있습니다.

## 새 배포 채널 추가

App은 조직 전체에 설치돼 있으므로 권한이나 시크릿은 건드리지 않습니다.

1. 대상 저장소에 워크플로를 추가합니다. 아래 뼈대에서 `work` 작업만 채웁니다.

   ```yaml
   name: <채널 이름>
   run-name: >-
     ${{ github.event_name == 'workflow_dispatch'
         && format('release {0}{1} [{2}]', inputs.tag || 'latest', inputs.dry_run && ' (dry-run)' || '', inputs.request_id)
         || github.event_name }}
   on:
     workflow_dispatch:
       inputs:
         tag: { type: string, default: "" }
         sha: { type: string, default: "" }
         dry_run: { type: boolean, default: false }
         request_id: { type: string, default: "" }
         latest: { type: boolean, default: false }
   permissions:
     contents: read
   jobs:
     release:
       uses: fission-systems/Fission/.github/workflows/release-identity.yml@main
       with:
         tag: ${{ inputs.tag }}
         sha: ${{ inputs.sha }}
         follow_latest: true        # 검증만 하는 대상은 false
     work:
       needs: release
       if: needs.release.outputs.proceed == 'true'
       runs-on: ubuntu-latest
       steps:
         - run: echo "${{ needs.release.outputs.tag }} ${{ needs.release.outputs.sha }}"
         # dry_run이면 쓰기·배포 단계를 건너뜁니다: if: ${{ !inputs.dry_run }}
   ```

   다섯 입력은 모두 선언해야 합니다(오케스트레이터가 항상 보냅니다). 실행 이름 형식도
   그대로 둡니다.
2. Fission `scripts/release/downstream.py`의 `TARGETS`에 한 줄을 추가합니다: 이름,
   저장소, 워크플로 파일, 최신을 따르는지, 제한 시간(분). 이미 반영됐는지 읽어서 알 수
   있는 대상이면 `already_done()`에 분기를 넣고, 없으면 같은 태그의 성공한 실행을
   기준으로 건너뜁니다. 워크플로 상단 주석의 대상 표와 이 문서의 표도 맞춥니다.
3. `gh workflow run "Release downstream" -R fission-systems/Fission -f tag=<최신 태그> -f targets=<이름> -f dry_run=true`로
   확인합니다.

## 운영

### 자동 실행

`Release Tag (CI green)`이 성공하면 자동으로 시작합니다. Actions → *Release downstream*에서
`Release downstream after run <id>` 실행의 Summary를 봅니다.

### 수동 실행, dry-run, 재시도

```bash
# 시험: 빌드·검증만, 배포·커밋 없음
gh workflow run "Release downstream" -R fission-systems/Fission -f tag=v1.2.0 -f dry_run=true

# 실패한 대상만 재시도 (Summary 하단에 정확한 targets 값이 나옵니다)
gh workflow run "Release downstream" -R fission-systems/Fission -f tag=v1.2.0 -f targets=homebrew,studio

# 이미 반영된 대상도 다시
gh workflow run "Release downstream" -R fission-systems/Fission -f tag=v1.2.0 -f targets=vscode -f force=true
```

`Release Tag` 실행이 이 기능 도입 전이라 `release-identity` 아티팩트가 없다면 위처럼
태그로 수동 실행합니다.

### 실패 구분

- `plan` 실패: 릴리스 신원이 맞지 않습니다(태그가 다른 커밋을 가리킴, 첨부된
  `release.json` 불일치, draft 상태 등). 어느 대상에도 손대지 않았습니다. 릴리스 쪽을
  먼저 조사합니다.
- `deploy (<target>)` 실패: 그 대상만의 문제입니다. Summary의 링크로 대상 저장소의
  실행을 열어 원인을 보고, 고친 뒤 그 대상만 재시도합니다.
- `error: no run ... appeared`: 대상 워크플로가 `main`에 없거나 입력이 맞지 않습니다.

## 장애 복구와 롤백

모든 대상은 실패 시 이전 정상 상태를 그대로 둡니다: 설치 테스트·빌드·링크 확인이
끝나기 전에는 커밋하거나 배포하지 않습니다.

| 대상 | 이전 상태로 되돌리기 |
|---|---|
| `studio` | 이전 정상 실행을 *Re-run all jobs* 하거나, 이전 태그로 `deploy.yml`을 수동 실행(`tag`만 주면 됩니다; 최신이 아닌 태그는 `rollback=true` 필요) |
| `homebrew` | `git revert <fission-cli 커밋>` 후 push. 시간별 예약 실행이 다시 최신으로 올리지 않도록, 문제가 해결될 때까지 예약 실행을 비활성화(`gh workflow disable update-formula.yml -R fission-systems/homebrew-tap`) |
| `homepage`, `profile` | 생성 커밋을 `git revert`. 다른 내용은 건드리지 않았으므로 충돌이 없습니다 |
| `integrations`, `scoop` | 생성 커밋을 `git revert`. 주간 예약 실행이 다시 올리지 않도록 문제가 해결될 때까지 해당 워크플로를 비활성화 |
| `orca` | 미러 커밋을 `git revert`하고 잘못된 `vX.Y.Z` 태그를 삭제합니다. 원본은 `fission-integrations`이므로 그쪽을 먼저 되돌립니다 |
| `mcp-registry` | Registry는 게시한 항목을 지우지 않습니다. `mcp-publisher status --status deprecated`(또는 `deleted`)로 그 버전을 숨기거나 경고를 붙이고, 고친 릴리스를 새 버전으로 게시합니다 |
| `npm` | npm은 게시한 버전을 다시 쓸 수 없습니다. `npm deprecate @fission-systems/cli@<버전> "<이유>"`로 경고를 붙이고(플랫폼 패키지도 같이), 고친 릴리스를 새 버전으로 게시합니다 |
| `vscode`, `setup-action`, `asdf` | 쓰는 것이 없어 되돌릴 것이 없습니다. 호환성 실패는 해당 저장소의 이슈로 다룹니다 |

릴리스 자체를 철회해야 하는 경우(예: 잘못된 바이너리)는 이 가이드의 범위가 아니며,
[Release checklist](RELEASE.md)의 절차를 따른 뒤 새 릴리스로 이 워크플로를 다시 돌립니다.

## 복구 경로로 남겨 둔 예약 실행

- `homebrew-tap`의 시간별 `update-formula.yml`: 최신 릴리스를 확인해 뒤처져 있으면 같은
  검증·설치 테스트를 거쳐 올립니다. GitHub은 활동이 없는 저장소의 예약 실행을 늦추거나
  멈추므로(실제로 v1.2.0은 하루 동안 반영되지 않았습니다) 이벤트 기반 경로가 주 경로이고
  예약 실행은 보조입니다.
- `studio`의 야간 실행: `/nightly/`를 main으로 다시 만들고 `/`는 최신 릴리스로 유지합니다.
- `.github`의 주간 실행: 프로필 링크를 확인하고 생성 영역을 최신 릴리스에 맞춥니다.
- `setup-fission`의 주간 실행: 기존 그대로입니다.
- `fission-integrations`·`scoop-bucket`의 주간 실행, `orca-fission`의 일간 실행: 최신 릴리스에
  뒤처져 있으면 같은 검사를 거쳐 따라잡습니다. `asdf-fission`은 주간으로 설치만 확인합니다.
- `fission-mcp-registry`의 6시간 간격 실행: Registry에 최신 릴리스가 없으면 같은 검사를 거쳐 게시합니다.
- `npm-fission`의 주간 실행: npm에 최신 릴리스가 없으면 같은 검사를 거쳐 게시합니다.

## 검증 기록

- `python3 -m unittest discover -s scripts/release -p 'test_*.py'`: 대상 선택, 프리릴리스·
  이전 릴리스 분류, 신원 불일치 각 경우, 완료 감지, 보고서의 재시도 안내.
- `actionlint`, `zizmor --min-severity high`: CI의 `lint-format` 작업과 같은 검사.
- 실제 GitHub에 대한 읽기 전용 `plan`: `downstream.py plan --tag <tag>`는 쓰기 없이
  신원 확인과 대상 판단만 합니다(App 없이 실행 가능).
