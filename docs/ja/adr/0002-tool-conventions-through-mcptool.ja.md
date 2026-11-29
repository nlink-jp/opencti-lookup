# ADR-0002: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | opencti-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/opencti-lookup#2 |

## Context

ADR-0001 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`handle`・`callTool`・`toolText`・`toolRawText`・`toolError`）と `structuredError`
- `decodeArgs`・`argNames`・`argError`
- `_meta` を ctx で運ぶ口（`metaKey`・`requestMeta`）と、pathguard の `workdir` を直に呼ぶこと
- 起動の差し替え口（`notifyContext`）と `(*Server).Serve`
- 探り 3 種と管の上のクライアントの試験

opencti-lookup は、構造化されたエラー（`{code, message[, details]}`）を持つ lookup で、`get_report_file` だけが作業ディレクトリにファイルを書く。移行の方針 §2.4 は、このリポを名指しで扱っている。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - 引数を取る 7 本は、それぞれの引数の構造体を `mcptool.Add` で登録する（いままでの無名の構造体に名前をつけた）。
   - `server_status`・`get_usage` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持つので、そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
   - `(*Server).Serve` は `(*Server).Build` に替わり、`*mcptool.Server` を返す。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_argument` から mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| 必須の引数（`values`・`query`・`id`・`name`）が無い・`null` | `invalid_argument` | `missing_argument`（mcptool） | `argument: <名前>` |
| エンジンが断る引数（指標でない値、知らない型・関係、範囲外の `limit`・`days`、この道具が出していない `cursor` など） | `invalid_argument` | `invalid_arguments` | `argument: <名前>` |
| 未知の名前・型の誤り | `invalid_argument` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| 作業ディレクトリの断り | `work_dir_*` | いまのまま（details も） | pathguard のとおり |
| ほかの失敗 | `not_found`・`not_configured`・`auth_failed` など | いまのまま | — |
| 結果を書き出せない・分類できない誤り | `internal_error` | `internal_error`（mcptool） | — |

   - 文言は、いまの文をそのまま使う（エンジンの検査の文も、そのまま）。必須の引数の無い呼び出しは mcptool が断るので、その文言は mcptool の `missing required argument "…"` になる。結果を書き出せないときの文言は、`encode result: …` から mcptool の `the result could not be encoded` になる。
   - エンジンは、断った引数の名前を `engine.Error.Arg` に持たせる（19 か所）。ハンドラはそれを `invalid_arguments` と `details.argument` に直すだけで、検査を写さない。エンジンのコードはいまのままなので、CLI のコードと終了コードは変わらない。
   - `get_usage` は、これまでどおり説明書を平文で返す（`mcptool.Text`）。
3. **作業ディレクトリ（方針 §2.4）**: `get_report_file` の作業ディレクトリは `mcptool/workdir` の `Resolve(ctx, a.WorkDir)` で決める（`work_dir` の引数、無ければ `_meta` の `jp.nlink/work_dir`）。`workdir.New(pgwd.Options{Protected, RequiredHint})` に、いまの守る場所と一文をそのまま渡すので、断りのコード・文言・details は変わらない。`work_dir` を `_meta` だけで渡した呼び出しが `missing_argument` で断られないよう、mcptool v0.1.5 を求める。CLI の `file --out` の断りは `*mcptool.Error` で見分ける。
4. **応答の上限**: 128 KB の上限は、送る形（mcptool が値を書くのと同じ 1 行、HTML の文字を逃がさない）を、JSON-RPC の応答の中でもう一度逃がした長さで測る（`onLine`）。いままでは字下げつきの文の長さで測っていた。切り方（`trimTail`）と文字列の予算（`capStrings`）は変えない。測った文そのものを `mcptool.Text` で返す。
5. **起動（方針 §2.3）**: `runMCP` は `(*Server).Build` でサーバを作り、`serve.Run` で動かす。`notifyContext` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行う。mcptool の既定の選択肢（`Workers` 1、`QueueDepth` 256、Warn 以上を stderr に出すログ）は、いままでの値と同じである（ADR-0001 の決定 2）。取り消しは、これまでどおり呼び出しの ctx でエンジンとダウンロードを止める（ADR-0001 の決定 5）。
6. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`serveOverClient`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と、`get_report_file` をパスを返すツールとして `tooltest.SchemaContract` を 1 本置く。
   - エンジンの 19 か所の断りの引数の名前を、エンジンの試験で全て押さえる。失敗のコードごとに MCP の上の試験を置き、文言は全体で比べる（作業ディレクトリの断りは、同じ選択肢の pathguard の誤りと比べる。保存する名前に先に置かれたリンクの断りは、その道筋への pathguard の判定と比べる）。誤りの文も、送るままの形（`<`・`>`・`&` を残し、`code` が先頭）で比べる。結果を書き出せないときの文言だけは試験しない。エンジンの型が書き出しに失敗しえないので、届かない。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.2.0 を組んだもの、資格情報を外した環境。送る呼び出しは、どれも引数の読み取りで断られ、OpenCTI への問い合わせは起きない）。
7. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（work_dir を取るので下限は v0.1.5。ADR-031 §3）。`github.com/nlink-jp/mcp` は v0.4.0 になる（mcptool が求める）。
8. **版**: minor を上げる（v0.3.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（字下げをやめる）。値は同じ。
- `<`・`>`・`&` が逃がされずに届く。`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。値は同じ。具体的には次のものである。
  - 結果の値: インスタンスに入れた人の書いた名前・説明・パターン・参照・ファイル名などの文、`get_report_file` の `work_dir`・`abs_path`（呼び出し側のディレクトリ）。
  - 誤りの文: インスタンスの誤りの本文、呼び出し側の値・型・id を引用する検査の文、呼び出し側の名前を引用する mcptool の `unknown argument "…"`、呼び出し側の `work_dir` を引用する作業ディレクトリの断りの文とその details（`work_dir`・`resolved`・`path`）、`internal_error` の文（Go の誤りの文）。
- 誤りの JSON の鍵の順が、`code`・`details`・`message` から `code`・`message`・`details` になる。
- 上限を送る形で測るので、結果を切る位置が変わる。
- 引数の誤りのコードが、上の表のとおりになり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合

- 引数の誤りが、どの引数かを持たない `invalid_argument` で返っていた（上の 2）。
- MCP サーバの診断（読めない標準入力、壊れた要求）が、`mcp` サブコマンドに渡した stderr ではなく、プロセスの stderr に出ていた（vpn-lookup が v0.2.0 で直したのと同じ不具合）。`Server.Log` で受け取り、サブコマンドの stderr に出すようにした（`fix(mcp)` のコミット）。

## Consequences

- `internal/mcp` には、ツール・スキーマ・応答の予算（`capStrings`・`trimTail`）と `get_report_file` の書き込みだけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| エンジンの検査をハンドラでエンジンより先に行う | 同じ検査の写しが 2 つになり、片方だけ直すと CLI と MCP が分かれる。エンジンが引数の名前を誤りに持たせれば足りる |

## References

- 組織 ADR-031、ADR-030、ADR-022、ADR-021 §2・§4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`（§2.4）、`docs/ja/design.ja.md` §5.1
- ADR-0001
- issue nlink-jp/opencti-lookup#2
