# BurpAgent V5.4.3 — Authorization Intelligence Core / Retry Context Fix

**V5.4.3 sửa ngữ cảnh thử lại và định nghĩa quyền trong prompt, đồng thời bổ sung chẩn đoán lỗi JSON.** Bản này tiếp tục dùng một Qwen local qua native API mặc định. Nền tảng chuyên sâu IDOR/BOLA, quyền chức năng và ranh giới tenant. Engine đối chiếu chính sách với bằng chứng; Qwen bổ sung một ý kiến có dẫn chiếu. Các kết quả được lưu riêng, cùng lịch sử đề xuất và kiểm tra.

Bản này cài vào `C:\Users\YOUR_USERNAME\Downloads\Local Model\Unified54`; dữ liệu tiếp tục dùng `authz_v54`. Có thể cài mới hoặc nâng từ đúng bản **V5.4.0, V5.4.1 hoặc V5.4.2** bằng `-Upgrade`, có kiểm tra và sao lưu mã cũ. Gói đi kèm mã V5.3 để mở trình xem báo cáo cũ từ cùng launcher. Không cần cài V5.0–V5.3 trước.

Trong log V5.4.2 mới nhất, installer hoàn thành; Qwen thực hiện **7 calls, chấp nhận 3/5 probe**. O002/O003 trả `EXPECTED_ACCESS` dù object policy là `DENY`, rồi trả `INVALID_JSON` ở lần thử lại. Checker giữ hai đề xuất đó ngoài accepted reviews. Đối chiếu mã cho thấy prompt chưa định nghĩa rõ `EXPECTED_ACCESS` cần cả hai cấp quyền `ALLOW`, và retry stateless chưa nhận đề xuất trước. V5.4.3 sửa hai điểm này và bổ sung lỗi cú pháp cụ thể. Chưa có phép đo Qwen thật của V5.4.3 trong môi trường build; xem [REPAIR_VI.md](REPAIR_VI.md).

## 1. Những gì đã có trong bản này

| Thành phần | Hành vi đã triển khai |
|---|---|
| Authorization mapping | Ma trận tài khoản × đối tượng × hành động; hiển thị quyền ở mức function và object cùng rule IDs. |
| BOLA/IDOR review | Đối chiếu người sở hữu, principal, role, tenant, chia sẻ theo đối tượng và quyền theo hành động. |
| BFLA review | Tách quyền gọi chức năng khỏi quyền thao tác trên một đối tượng. |
| Evidence validation | Kiểm tra file receipt, SHA-256, nội dung liên kết và các mâu thuẫn trong cùng bối cảnh. |
| False-positive reduction | Phân biệt truy cập được cấp hợp lệ, từ chối, chưa đủ bằng chứng và mâu thuẫn. HTTP 200 không tự trở thành bằng chứng truy cập. |
| Adaptive behavior | Ưu tiên bước kiểm tra theo bằng chứng còn thiếu; ghi nhớ phản hồi hữu ích trong từng project và loại tình huống. |
| Qwen local | Native API mặc định, giữ tùy chọn structured/auto; mỗi request xử lý một observation, dẫn chiếu đúng ID và chọn check theo dependency tier. |
| Consistency checks | Ghi rõ vai trò evidence; kiểm tra outcome và dẫn chiếu chính, giữ proposal/issue facts của từng attempt, retry riêng hàng lỗi trong ngân sách hiện có. |
| Retry context | Gửi lại đúng đề xuất trước đã hợp lệ schema, dùng alias của cùng observation, kèm vấn đề cần xem lại; định nghĩa đầy đủ quyền function/object. |
| JSON diagnostics | Ghi loại lỗi cú pháp, vị trí và số token được server báo; phân biệt chạm mức token với thông báo cắt đầu ra rõ ràng. |
| Giao diện | Tkinter tiếng Việt, bảng ma trận, bước tiếp theo, xem JSON và mở HTML. |
| Xuất kết quả | JSON, HTML, CSV ma trận và bản nháp Markdown cho mỗi hồ sơ phân tích. |
| Benchmark | 46 tình huống tổng hợp với 47 nhãn probe độc lập; có ca đủ bằng chứng, thiếu bằng chứng, chia sẻ hợp lệ và mâu thuẫn. |
| V5.3 | Nút **Báo cáo V5.3** mở trình xem cũ được đóng gói nguyên trạng. |

**Ý nghĩa của bằng chứng:** receipt là bản ghi JSON về chính sách hoặc quan sát. Hash khớp chứng minh tính nhất quán giữa byte đang đọc và hồ sơ đã nộp. Nó không chứng minh người tạo receipt đã mô tả đúng ứng dụng. Các trường `identity_verified`, `object_binding_verified`, `effect_verified` là tuyên bố của analyst dựa trên việc xem bản ghi thực tế. Không tự đổi chúng thành `true` để làm kết quả chuyển màu.

## 2. Yêu cầu chạy

- Windows 11; launcher viết cho Windows PowerShell 5.1.
- Python **3.10 trở lên**. Phần phân tích dùng thư viện chuẩn, không cần `pip install`.
- Tkinter để mở GUI. Có thể dùng CLI nếu môi trường Python không có Tkinter.
- LM Studio cùng model local `qwen3.5-9b` nếu dùng **Qwen phân tích**. Phân tích offline và benchmark không cần server model.

Launcher tìm Python theo thứ tự: môi trường `Downloads\LocalCVEKnowledge\.venv\Scripts\python.exe`, `py.exe -3`, rồi `python.exe`. Có thể chỉ định đường dẫn đầy đủ bằng `-PythonExe`.

Mặc định **`-Transport native`** dùng `http://127.0.0.1:1234/api/v1/chat` và gửi rõ `reasoning: "off"`; tham khảo [LM Studio native chat](https://lmstudio.ai/docs/developer/rest/chat). Đây là đường gọi đã hoàn thành lượt V5.4.1 nói trên, nên bản sửa dùng nó làm mặc định.

`-Transport structured` vẫn dùng `http://127.0.0.1:1234/v1/chat/completions` với `response_format` loại `json_schema`; xem [LM Studio Structured Output](https://lmstudio.ai/docs/developer/openai-compat/structured-output). `-Transport auto` vẫn bắt đầu bằng structured và có thể chuyển sang native trong attempt còn lại khi cần fallback. Đường structured dùng cấu hình thinking của server. Cả hai đường đều phải qua kiểm tra cấu trúc và consistency trong ứng dụng; JSON Schema không tự xác minh tính đúng của outcome.

Model ID phải trùng ID được LM Studio chấp nhận; tên file GGUF và ID API có thể khác nhau. Ba tùy chọn transport dùng cùng một model local trên cùng server.

## 3. Cài vào thư mục Local Model

Tải ZIP phát hành về máy trước. Đổi `$zip` bên dưới nếu trình duyệt lưu ở nơi khác hoặc thêm hậu tố vào tên file. **Chạy toàn bộ khối**, gồm `& { ... }`, để lỗi đầu tiên dừng các bước tiếp theo.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $zip = Join-Path $HOME 'Downloads\BurpAgentAuthz543_RetryContextFix_Windows11.zip'
    $root = Join-Path $HOME 'Downloads\Local Model'

    if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) {
        throw "Chua tim thay ZIP: $zip. Hay tai file va sua dung duong dan."
    }

    Get-FileHash -LiteralPath $zip -Algorithm SHA256
    $stage = Join-Path $HOME ('Downloads\BurpAgentV543_Setup_' + [guid]::NewGuid().ToString('N'))
    Expand-Archive -LiteralPath $zip -DestinationPath $stage
    $installer = Join-Path $stage 'BurpAgentAuthz54\Install.ps1'
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        throw "Khong tim thay Install.ps1 trong ZIP da giai nen: $installer"
    }

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -InstallRoot $root -Upgrade
    if ($LASTEXITCODE -ne 0) { throw 'V5.4.3 installation failed' }

    $launch = Join-Path $root 'Unified54\Launch.ps1'
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch -Action demo
    if ($LASTEXITCODE -ne 0) { throw 'V5.4.3 offline demo failed' }

    Write-Host '[PASS] V5.4.3 installed; offline demo completed.' -ForegroundColor Green
}
```

Đối chiếu SHA-256 của ZIP với giá trị trong thông báo phát hành. Việc chỉ in hash chưa tự so sánh với giá trị mong đợi. Installer kiểm tra manifest `SHA256SUMS.txt` của các file bên trong, chạy regression tests và kiểm tra staged package trước khi đưa vào `Unified54`.

Với `-Upgrade`, installer nhận diện manifest của đúng bản V5.4.0, V5.4.1 hoặc V5.4.2 đã phát hành, kiểm tra toàn bộ mã cũ và sao lưu nguyên thư mục trước khi thay mã tại `Unified54`. Bản V5.4.2 được sao lưu thành `BurpAgentBackups\Unified54-5.4.2-<uuid>`; bản cũ khác có tên chứa đúng phiên bản của nó. Dữ liệu `authz_v54` và các backup đã có được giữ. Cài mới cũng dùng được khối lệnh trên.

Cài lại đúng cùng một gói V5.4.3 được nhận diện là `ALREADY_INSTALLED`. Bản cũ có file bị sửa, thiếu hoặc bổ sung sẽ được giữ nguyên và installer báo lý do cụ thể. Nếu kiểm tra cuối sau khi thay mã thất bại, installer tự khôi phục thư mục mã cũ. Không cần di chuyển dữ liệu `authz_v54`. Có thể dùng `Install.ps1 -CheckOnly -Upgrade` để kiểm tra gói, bản đang cài và tests mà chưa nâng cấp.

Nếu cần chỉ định Python:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer `
    -InstallRoot $root -Upgrade `
    -PythonExe 'C:\duong-dan-Python\python.exe'
```

## 4. Mở một giao diện chung

```powershell
$root = Join-Path $HOME 'Downloads\Local Model'
$launch = Join-Path $root 'Unified54\Launch.ps1'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch -Action gui
```

Lần đầu, bấm **Ca mẫu** rồi **Phân tích offline**. Đọc các tab **Kết luận & bằng chứng**, **Ma trận quyền**, **Bước kiểm tra tiếp theo** và **JSON & truy vết**. **Mở HTML** mở bản báo cáo đã xuất. Khi đã có hồ sơ riêng, chọn **Mở case.json**.

Ở mỗi probe, chọn một bước kiểm tra rồi bấm **Hữu ích** hoặc **Ít hữu ích**. Phản hồi ảnh hưởng thứ tự ưu tiên ở những lần phân tích sau trong cùng project và loại tình huống. Tắt **Thích ứng từ phản hồi** để so với thứ tự cơ sở. Phản hồi không đổi chính sách, nội dung evidence, trạng thái finding hay trọng số Qwen.

Nút **Báo cáo V5.3** mở công cụ review cũ. V5.3 tiếp tục nhận định dạng báo cáo của nó; hồ sơ authorization V5.4 dùng định dạng riêng.

## 5. Chạy Qwen local

Mở local server trong LM Studio, chọn đúng model, rồi dùng:

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $root = Join-Path $HOME 'Downloads\Local Model'
    $launch = Join-Path $root 'Unified54\Launch.ps1'
    $case = Join-Path $root 'Unified54\examples\demo\case.json'

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch -Action doctor -CheckModel
    if ($LASTEXITCODE -ne 0) { throw 'Doctor failed' }

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch `
        -Action analyze -Case $case -UseModel `
        -Model 'qwen3.5-9b' -Transport native -Tokens 1024 -Timeout 180
    if ($LASTEXITCODE -eq 2) {
        Write-Warning 'Ket qua offline da luu; Qwen chua hoan thanh. Xem model_review.status trong JSON.'
    } elseif ($LASTEXITCODE -ne 0) {
        throw 'Authorization analysis failed'
    }
}
```

`doctor -CheckModel` ghi trạng thái kết nối trong JSON. `HTTP_200` ở endpoint danh sách model chỉ cho biết server trả lời; chưa chứng minh model đã tải xong hoặc suy luận đúng. Nếu có xác thực, đặt token trong biến môi trường `LM_API_TOKEN` của phiên PowerShell trước khi chạy launcher. Không đưa token vào case, báo cáo hoặc tham số model.

Review chọn tối đa **6 probe**, ưu tiên probe thiếu bằng chứng hoặc mâu thuẫn. **Mỗi request chỉ có một observation**, yêu cầu đúng một evidence ID và một check ID thuộc dependency tier thấp nhất. Input ghi rõ vai trò policy, observation đang xét và observation đối chứng. Khi kết luận một outcome cụ thể, dẫn chiếu chính phải là evidence của chính observation đang xét; policy hoặc control riêng lẻ không chứng minh outcome của probe. Toàn bộ evidence và kế hoạch của engine vẫn được giữ trong báo cáo.

Sau khi JSON và references hợp lệ, checker kiểm tra các mâu thuẫn được định nghĩa trong contract. `EXPECTED_ACCESS` cần cả function/object policy `ALLOW` cùng protected effect đã xác nhận và gắn đúng đối tượng. Policy `DENY` chỉ diễn tả quyền bị cấm; `DENIAL_OBSERVED` cần bằng chứng từ chối thực sự. Proposal và facts liên quan được giữ trong `attempts[].proposal` và `attempts[].consistency`. Lần thử lại nhận `previous_proposal` với bốn trường đã hợp lệ schema, dùng alias cùng observation và `retry_feedback`; model vẫn tự chọn một trong năm trạng thái. Chỉ hàng lỗi được thử lại, tối đa hai attempts trong ngân sách chung.

Với `INVALID_JSON`, xem `attempts[].validation_error.json_diagnostic` để biết loại lỗi, framing và offset/line/column nếu có. Offset tính trên văn bản đã trim và bỏ một cặp code fence bao ngoài hợp lệ. Không lấy riêng một object nằm trong prose hoặc tự thêm dấu đóng để nhận câu trả lời. `output_limit_evidence` chỉ tóm tắt metadata server: `SERVER_REPORTED` khi có `finish_reason=length`, `AT_REQUESTED_CAP_ONLY` khi số token chạm mức yêu cầu mà không có thông báo đó, `BELOW_REQUESTED_CAP` khi số token thấp hơn, hoặc `NOT_REPORTED`. Việc chạm mức token chưa tự chứng minh JSON bị cắt.

Mỗi probe có tối đa **2 attempts**, tính cả lần chuyển transport, nên tối đa **12 calls/review**. Các probe thành công được giữ lại khi probe khác lỗi; trạng thái tổng khi đó là `MODEL_PARTIAL_OFFLINE_FALLBACK`. JSON ghi rõ:

| Trường | Nghĩa |
|---|---|
| `selected_count` | Số probe được chọn, tối đa 6. |
| `sent_count` | Số probe thực sự đã có ít nhất một attempt. |
| `reviewed_count` | Số probe đã có phản hồi model qua cả kiểm tra cấu trúc và consistency. |
| `failed_count` | Số probe đã thử nhưng chưa có phản hồi hợp lệ. |
| `selected_not_attempted_count` | Đã chọn nhưng chưa gọi, chẳng hạn vì hết ngân sách thời gian. |
| `not_sent_count` | Tất cả probe chưa gửi, gồm cả phần ngoài tối đa 6 và phần đã chọn nhưng chưa thử. |
| `structure_valid_count` | Số probe có ít nhất một proposal đúng cấu trúc. |
| `consistency_checked_count` | Số probe có ít nhất một proposal được kiểm tra consistency; bằng số trên. |
| `consistency_rejected_count` | Số probe từng có proposal bị consistency checker từ chối. |
| `consistency_recovered_count` | Trong số đã bị từ chối, số probe cuối cùng có review được chấp nhận sau retry. |
| `unresolved_consistency_count` | Số probe từng bị từ chối và chưa có review được chấp nhận. |

Các số đếm consistency ở bảng trên tính theo **probe riêng biệt**, không cộng lại mỗi attempt. `calls` mới là số lần gọi, bao gồm retry.

`-Timeout` nhận 1–300 giây và là ngân sách retry dùng chung cho cả review, không phải 180 giây mới cho từng probe. Timeout của thư viện HTTP áp dụng cho thao tác socket nên đây không phải cam kết hủy cứng đúng thời điểm. Server có thể còn sinh nội dung sau khi client đã timeout. `-Tokens` nhận 256–8192, mặc định 1024, áp dụng mỗi request. Tăng token không phải cách sửa mặc định cho lỗi reference; trước hết đọc `validation_error.field`, `code` và tập ID `allowed` trong attempt.

Lượt review hoàn tất vẫn dùng trạng thái `MODEL_STRUCTURE_VALID`, kèm **`consistency_status: "CHECKS_PASSED"`** khi toàn bộ probe đã chọn được chấp nhận. `ISSUES_REMAIN` nghĩa là còn probe có vấn đề consistency chưa giải quyết; `NOT_COMPLETE` nghĩa là đã kiểm tra một phần nhưng chưa chấp nhận đủ các probe đã chọn; `NOT_CHECKED` nghĩa là chưa có proposal nào đi qua bước đó.

Nếu lỗi kết thúc là consistency và không có review nào được chấp nhận, trạng thái là `MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK`. Khi chỉ một phần probe được chấp nhận, `MODEL_PARTIAL_OFFLINE_FALLBACK` giữ các review đạt và kết quả offline đầy đủ. Một lỗi kết thúc khác có thể hiện ở top-level status; đọc thêm `ISSUES_REMAIN` và `unresolved_consistency_count` để thấy vấn đề consistency còn lại. Proposal bị từ chối không được tự sửa nhãn để đưa vào danh sách accepted reviews. Đọc `not_sent_count`, attempts và bằng chứng gốc; `CHECKS_PASSED` chỉ có nghĩa không vi phạm bộ kiểm tra hữu hạn này, không chứng minh model đúng mọi mặt. `agrees_with_classifier` tiếp tục là dữ liệu so sánh, không phải điều kiện ép model đồng ý.

`REASONING_ONLY`, `OUTPUT_LIMIT` và lỗi không có final message vẫn được chẩn đoán riêng; nội dung thinking không được lấy làm câu trả lời cuối.

## 6. Đưa hồ sơ thật vào làm việc

1. Tạo một thư mục case dưới `authz_v54\cases`; sao chép `Unified54\examples\analyst-template.json` thành `case.json`.
2. Dùng alias ngắn cho tài khoản, tenant và đối tượng. Tách mỗi bối cảnh quyền bằng `context_id`; khi role, membership, share hoặc chính sách thay đổi, tạo bối cảnh mới.
3. Ghi chính sách cho cả function và object. Chỉ đặt `complete: true` khi đã xác nhận rằng các rule mô tả đủ quyền cho phạm vi case.
4. Xem lại các bản ghi của tài khoản thử nghiệm và tài khoản đối chứng. Ghi điều quan sát được; trường chưa kiểm chứng để `null` hoặc `unknown` theo schema.
5. Tạo policy receipt và observation receipts theo [CASE_FORMAT.md](docs/CASE_FORMAT.md), tính hash cho đúng bytes và khai báo chúng trong `evidence`.
6. Mở `case.json`, phân tích offline, bổ sung điểm còn thiếu; sau đó gọi Qwen khi cần một ý kiến bổ sung.

V5.4 chưa tự nhập Burp XML/HAR hay trích xuất một phiên người dùng từ HTTP. Việc chuyển từ capture sang các trường có cấu trúc vẫn do analyst thực hiện. Case mẫu có `dataset: "synthetic"`; helper tạo bundle tổng hợp chỉ chấp nhận loại này. Không dùng helper đó để biến dữ liệu mô phỏng thành hồ sơ đã kiểm chứng.

## 7. Đọc năm trạng thái

| Trạng thái | Ý nghĩa |
|---|---|
| `SUPPORTED_POLICY_VIOLATION` | Bản ghi đã nộp hỗ trợ một hành vi bị policy từ chối, có hiệu ứng được gắn đúng đối tượng và đối chứng đủ điều kiện. Cần analyst kiểm chứng tính thật của ghi nhận và tác động. |
| `EXPECTED_ACCESS` | Truy cập quan sát được phù hợp với quyền được khai báo. |
| `DENIAL_OBSERVED` | Có ghi nhận từ chối cho đúng tổ hợp đang xét. Không suy rộng thành kết luận toàn bộ ứng dụng an toàn. |
| `INSUFFICIENT_EVIDENCE` | Thiếu chính sách, danh tính, liên kết đối tượng, outcome, receipt hoặc đối chứng cần thiết. |
| `CONFLICTING_EVIDENCE` | Có mâu thuẫn chính sách/ghi nhận, hash không khớp, liên kết receipt sai hoặc đối chứng mâu thuẫn. |

File CSV là ma trận chính sách được khai báo. Một ô có observation chưa đồng nghĩa ô đó có đủ bằng chứng. Những ô chưa có observation chưa được kiểm thử bởi ứng dụng này.

## 8. Benchmark và so sánh model

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch -Action benchmark

powershell.exe -NoProfile -ExecutionPolicy Bypass -File $launch `
    -Action model-compare -Case $case `
    -Model 'qwen3.5-9b' -Transport native -Tokens 1024 -Timeout 180
```

Benchmark offline có **46 scenarios / 47 probe labels**. Bản kiểm thử hiện tại đạt **47/47 trạng thái mong đợi**, có **0 false positive trong 10 ca âm đã gán nhãn**, và phát hiện **12/17 ca dương tổng hợp** khi tính cả 5 ca cố ý thiếu bằng chứng. Vì vậy recall đầy đủ là **70,59%**, còn decision coverage là **22/47 = 46,81%**. Các con số này đánh giá contract của bộ đối chiếu trên bộ fixture nhỏ được viết cho bản này; chúng không phải độ chính xác Qwen hay hiệu quả hunting thực tế.

`model-compare` chạy hai điều kiện từ cùng một snapshot case: baseline và augmented. Mỗi điều kiện có ngân sách timeout riêng, tối đa 12 calls, nên comparison tối đa 24 calls nếu còn đủ thời gian. Cả hai nhận các điều kiện bằng chứng có cấu trúc; augmented thêm hướng dẫn và thứ tự ưu tiên thích ứng. Các evidence gaps/check options đã được engine suy ra, nên đây là **chẩn đoán prompt có trợ giúp**, chưa phải bài đo khả năng phát hiện độc lập của AI. `ground_truth_accuracy` được để `null`. Chi tiết trong [BEHAVIOR_AND_EVALUATION.md](docs/BEHAVIOR_AND_EVALUATION.md).

Kết quả regression, kiểm tra installer và môi trường phát hành thực tế nằm trong `TEST_RESULTS.md`. Bản này chưa được chạy trực tiếp trên Windows của bạn hoặc với Qwen đang chạy trên máy bạn. Tests dùng client giả lập không được tính thành lần gọi model thật.

## 9. Tệp dữ liệu và xử lý lỗi

| Đường dẫn tương đối trong Local Model | Nội dung |
|---|---|
| `Unified54` | Mã phát hành, launcher, docs, examples, tests và bản V5.3 đi kèm. |
| `authz_v54\cases` | Các bản sao case mẫu do demo tạo; nơi đề xuất lưu case của bạn. |
| `authz_v54\reports` | Kết quả JSON, HTML, CSV, Markdown. Benchmark/model-compare xuất JSON. |
| `authz_v54\memory.sqlite3` | Phản hồi về mức hữu ích của bước kiểm tra; được tạo khi cần. |
| `adaptive_v53` | Dữ liệu của công cụ V5.3 khi bạn mở nó; tách khỏi memory V5.4. |
| `BurpAgentBackups\Unified54-5.4.0-<uuid>` hoặc `Unified54-5.4.1-<uuid>` | Bản sao nguyên trạng của đúng phiên bản mã trước nâng cấp. |

| Vấn đề | Cách xử lý |
|---|---|
| Không tìm thấy ZIP / `Install.ps1` | Xác nhận file đã tải, sửa `$zip`, giải nén toàn bộ gói và kiểm tra đúng thư mục `BurpAgentAuthz54`. |
| Python không được tìm thấy | Dùng `-PythonExe` với đường dẫn tuyệt đối đến Python 3.10+. |
| GUI báo thiếu Tkinter | Dùng Python có Tcl/Tk hoặc chạy các action CLI; `doctor` cho biết `tkinter_available`. |
| Server Qwen không kết nối / sai quyền | Xem LM Studio đang lắng nghe ở `127.0.0.1:1234`, model ID và `LM_API_TOKEN` nếu server yêu cầu. |
| `MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK` | Đọc `attempts[].validation_error`: đúng trường, mã lỗi, observation và ID được phép. Lỗi reference không tự chứng minh JSON bị cắt hoặc thiếu token. |
| `MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK` | Đọc proposal và `consistency.issues` của từng attempt; đối chiếu outcome, vai trò citation và facts. Tăng token không tự giải quyết mâu thuẫn sự kiện. |
| `MODEL_PARTIAL_OFFLINE_FALLBACK` | Các probe model đã review vẫn được giữ; xem `reviewed_count`, `failed_count`, `selected_not_attempted_count` và `row_results`. |
| `REASONING_ONLY` / `OUTPUT_LIMIT` | Đây là lỗi đầu ra riêng với lỗi reference. Xem metadata và transport; đường native gửi `reasoning: off`, đường structured theo cấu hình server. |
| `INVALID_JSON` | Đọc `json_diagnostic` và output/input tokens của đúng attempt. Không suy ra thiếu token từ tên lỗi này. |
| `MULTIPLE_FINAL_MESSAGES` | Native envelope có nhiều message cuối; adapter không ghép chúng thành một câu trả lời mới. Xem server response. |
| Receipt `MISSING` | Kiểm tra đường dẫn tương đối tính từ thư mục chứa `case.json` và việc copy đủ thư mục `evidence`. |
| `HASH_MISMATCH` / `BINDING_MISMATCH` | Đối chiếu bản ghi gốc trước khi tạo phiên bản receipt mới. Không đổi hash chỉ để che một thay đổi không giải thích được. |
| Bản V5.4.0/V5.4.1 đã sửa không được nâng cấp tự động | `-Upgrade` chỉ thay đúng bản phát hành đã kiểm tra; installer giữ nguyên bộ mã khác và báo tên file/lý do để xem xét. |

Mã thoát CLI: **0** cho action hoàn tất; **1** cho lỗi input/runtime hoặc benchmark không khớp kỳ vọng; **2** khi phân tích offline đã lưu nhưng yêu cầu model phải fallback. Xem nội dung report để đánh giá kết luận authorization, không suy ra từ mã thoát đơn thuần.

## 10. Phạm vi và nguồn

V5.4 hiện làm phân tích hồ sơ và hỗ trợ nghiên cứu authorization. Nó chưa thực hiện request đến target, tự replay Burp, tạo exploit, fine-tune Qwen, xây RAG toàn văn hoặc huấn luyện trọng số từ feedback. Model weights, LM Studio và Python không nằm trong ZIP. Các module RCE/SQLi/XSS/LFI cũ vẫn được giữ nguyên tại vị trí cũ nếu bạn đã cài chúng; bản này tập trung phát triển authorization.

Khái niệm quyền trên từng đối tượng và quyền thực hiện chức năng được đối chiếu với [OWASP API1:2023 BOLA](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) và [OWASP API5:2023 BFLA](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/). Ma trận quyền tham khảo cách tổ chức trong [OWASP Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html). [CWE-639](https://cwe.mitre.org/data/definitions/639.html) là một tham chiếu về bypass qua khóa do người dùng kiểm soát, không phải nhãn tự động áp lên mọi lỗi authorization.

Xem [LICENSE-NOTICES.md](LICENSE-NOTICES.md) về nguồn mã và thành phần đi kèm.
