# Behavior thích ứng và cách đánh giá V5.4.3

V5.4.3 bổ sung ngữ cảnh thử lại cho lời gọi stateless và định nghĩa rõ quyền function/object trong prompt. Checker từ V5.4.2 tiếp tục kiểm tra proposal sau JSON/references. Contract authorization, schema case và dữ liệu `authz_v54` được giữ. Gọi model thành công, trả đúng JSON và vượt qua consistency checks là các điều kiện riêng; cần đo độ chính xác nghiên cứu bằng dữ liệu phù hợp. Xem [REPAIR_VI.md](../REPAIR_VI.md).

Log native V5.4.2 của người dùng cho thấy 7 calls trong 89,703 giây, chấp nhận 3/5 probe. O002/O003 gán `EXPECTED_ACCESS` khi function `ALLOW` và object `DENY`; lần thử lại trả `INVALID_JSON`. Ngữ cảnh quyền đã có trong input, nhưng prompt trước đó chưa định nghĩa rõ phép kết hợp hai cấp quyền và retry không mang theo proposal cần sửa. Đây là các điểm kiểm tra được trong mã và đầu ra; không cho biết model đã suy nghĩ như thế nào. Log cũ không được tính thành kết quả đo Qwen V5.4.3.

## 1. Các lớp làm việc

| Lớp | Đầu vào | Đầu ra và quyền quyết định |
|---|---|---|
| Bộ đối chiếu evidence | Case, policy và các receipt local | Đánh giá quyền, integrity, đối chứng, mâu thuẫn và năm trạng thái phân tích. |
| Bộ chọn bước tiếp theo | Kết quả đối chiếu và feedback trong project | Danh sách check có lý do, thứ tự phụ thuộc và mức ưu tiên. |
| Qwen local | Một observation mỗi request, sự kiện có cấu trúc, check options, evidence IDs | Ý kiến riêng theo JSON; chọn đúng một evidence ID và một check ID thuộc dependency tier thấp nhất. |
| Consistency checker | Proposal đúng schema, typed facts và vai trò evidence của observation | Kiểm tra một tập điều kiện hữu hạn, lưu issues/facts và yêu cầu retry riêng hàng lỗi; không sửa assessment thay model. |

Qwen không thay thế kết quả của bộ đối chiếu. Memory không sửa policy, effect, receipt hay trạng thái finding. Checker không dùng `agrees_with_classifier` làm điều kiện chấp nhận. Một ý kiến model thận trọng hơn vẫn có thể được chấp nhận dù khác engine, miễn không vi phạm các kiểm tra đã định nghĩa. Proposal bị từ chối vẫn được lưu trong lịch sử attempts để analyst xem xét.

## 2. Thứ tự kiểm tra phụ thuộc vào bằng chứng

Chỉ những check liên quan đến observation mới được đưa vào kế hoạch. Các bước được chia theo điều kiện phải giải quyết trước:

| Tier | Các việc có thể xuất hiện |
|---:|---|
| 0 | Giải quyết mâu thuẫn; ghi nhận lại cùng bối cảnh quyền. |
| 1 | Xác nhận policy, danh tính phiên, hoặc bổ sung receipt. |
| 2 | Gắn nội dung/tác động với đúng đối tượng. |
| 3 | Xác nhận protected content hoặc state readback. |
| 4 | Bổ sung comparator được policy cho phép. |
| 5 | Lặp lại kiểm chứng, rà chia sẻ hợp lệ, ranh giới tenant/function hoặc phạm vi kết quả từ chối. |
| 6 | Hoàn thiện hồ sơ báo cáo. |

Ví dụ, một HTTP 200 chưa gắn với object sẽ ưu tiên **BIND_OBJECT** trước việc hoàn thiện báo cáo. Một comparator mâu thuẫn yêu cầu **RECONCILE** trước khi dùng nó để hỗ trợ kết luận. Khi policy cho phép truy cập do share, kế hoạch yêu cầu xem lại share thay vì coi khác owner là bằng chứng lỗi.

Trong mỗi tier, check có điểm ưu tiên cao hơn được xếp trước; tie được giải quyết ổn định bằng ID. Feedback chỉ điều chỉnh điểm trong tier. Nó không đưa bước báo cáo lên trước bước xác minh danh tính hoặc đối chiếu dữ liệu đang thiếu.

## 3. Memory học điều gì?

`authz_v54/memory.sqlite3` lưu đánh giá `+1` hoặc `-1` cho check. Khóa lưu gồm hash project, hash nguồn phân tích, observation ID và check ID. Vote lại đúng bản ghi/check thay thế vote trước, thay vì cộng vô hạn cho cùng một lượt.

Khi áp dụng feedback, bộ xếp hạng nhóm theo project, action, quan hệ cùng/khác tenant và trạng thái phân tích. Mức điều chỉnh tổng được chặn trong **−2 đến +2**. Dữ liệu `synthetic` và `analyst` được tách vùng nhớ ngay cả khi trùng `project_id`.

Hệ quả thực tế:

- Preference của project A không được áp sang project B.
- Demo tổng hợp không dạy preference cho project dữ liệu analyst.
- Feedback nói một check “ít hữu ích” không xóa check còn bắt buộc bởi evidence gap.
- Model weights không thay đổi; đây không phải fine-tuning hay reinforcement learning của Qwen.
- Bản ghi đã sửa có source hash mới, nên là một đầu vào khác để truy vết.

Tắt checkbox **Thích ứng từ phản hồi**, hoặc dùng `-Baseline` với `-Action analyze`, để bỏ phần điều chỉnh từ memory. Lưu ý: `-Baseline` của action `analyze` chỉ bỏ memory ranking; nếu có `-UseModel`, review Qwen vẫn dùng guidance mặc định. Để so prompt baseline/augmented, dùng action `model-compare`.

Có thể gửi feedback từ CLI, với đường dẫn JSON vừa xuất và các ID thực sự xuất hiện trong `plans`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$HOME\Downloads\Local Model\Unified54\Launch.ps1" `
    -Action feedback `
    -Result 'C:\duong-dan-report\authz-result.json' `
    -Observation 'O002' -Check 'BIND_OBJECT' -Rating useful
```

Thay đường dẫn và ID bằng giá trị thực tế của hồ sơ. `-Rating not-useful` ghi phản hồi ngược lại. Không dùng vote để xác nhận một finding đã đúng; phản hồi này chỉ đánh giá mức hữu ích của bước kiểm tra.

## 4. Qwen nhận gì và phản hồi thế nào?

Model input dùng alias mới cho observation và evidence, kèm action, quan hệ tenant, các verdict policy, typed evidence conditions, evidence gaps, conflicts, integrity và check options. Vai trò của policy receipt, receipt của observation đang xét và receipt của comparator được nêu riêng. Model không nhận raw HTTP, cookie, URL mục tiêu hoặc toàn bộ file capture. Các label mong đợi của benchmark không được đưa vào input.

Mỗi review chọn tối đa sáu probe và gửi **từng observation trong một request riêng**. Các probe đang thiếu bằng chứng/mâu thuẫn được chọn trước, rồi đến candidate có bản ghi hỗ trợ. Danh sách đó là chọn mẫu vận hành, không phải sampling ngẫu nhiên dùng để đo accuracy. Mỗi request có đúng tập observation/evidence/check IDs của hàng đang xét, giúp tránh lẫn references giữa các observation.

### Đường gọi và ràng buộc đầu ra

**Mặc định V5.4.3 tiếp tục là `-Transport native`**, dùng `http://127.0.0.1:1234/api/v1/chat`. Payload gửi rõ `reasoning: "off"`, theo [LM Studio native chat](https://lmstudio.ai/docs/developer/rest/chat). Đường native đã trả lời được trên máy người dùng ở V5.4.1 và V5.4.2; chất lượng nội dung cần được đánh giá riêng.

`-Transport structured` vẫn dùng `http://127.0.0.1:1234/v1/chat/completions`, có `response_format: {"type": "json_schema", ...}`. Schema giới hạn observation ID vào đúng một giá trị, evidence ID vào tập được cấp cho observation đó, và check ID vào các check có tier thấp nhất. Cấu trúc này dùng khả năng [Structured Output của LM Studio](https://lmstudio.ai/docs/developer/openai-compat/structured-output); server/model vẫn cần hỗ trợ đường gọi đó, và ứng dụng luôn kiểm tra lại phản hồi.

`-Transport auto` vẫn bắt đầu bằng structured. Khi cần thử lại do endpoint/schema/phản hồi không đáp ứng, ứng dụng có thể chuyển attempt còn lại sang native; các probe sau trong cùng review tiếp tục dùng native. **Lỗi consistency được retry trên cùng transport**, vì wire format đã thành công và mâu thuẫn sự kiện không phải lỗi endpoint. Đường structured dùng cấu hình thinking của server; `reasoning_control` trong diagnostics ghi rõ `server_setting` hoặc `request_off`.

Có thể chọn `-Transport structured` hoặc `-Transport native` để chỉ dùng một đường gọi. Lỗi xác thực HTTP 401/403 được giữ để sửa token/quyền; không đổi transport để thử bỏ qua lỗi đó. Hai đường gọi dùng cùng model ID trên cùng local server, không phải hai model độc lập.

Model phải trả một object dạng:

```json
{
  "reviews": [
    {
      "observation_id": "O1",
      "assessment": "INSUFFICIENT_EVIDENCE",
      "evidence_ids": ["E1"],
      "check_ids": ["VERIFY_IDENTITY"]
    }
  ]
}
```

Các ID trong ví dụ chỉ minh họa. Mỗi phản hồi phải có đúng **một review**, **một evidence ID** và **một check ID**; check phải thuộc dependency tier thấp nhất trong các check được cấp. Assessment thuộc enum. ID lạ, ID của observation khác, phần tử trùng lặp hoặc trường dư đều bị từ chối, không tự đổi thành ID gần giống. Một câu trả lời đúng JSON nhưng bỏ qua bước tiền đề vẫn không được nhận.

Một evidence ID ở đây là dẫn chiếu ưu tiên của ý kiến model, không phải toàn bộ bộ chứng cứ. Báo cáo engine vẫn giữ tất cả evidence IDs, rule IDs, controls và kế hoạch đầy đủ. Phản hồi được gom vào mảng `reviews` sau khi từng hàng vượt qua cả kiểm tra cấu trúc và consistency.

### Kiểm tra nhất quán sau JSON/ID

Chính sách mô tả việc một thao tác **được phép hay bị cấm**. Observation mô tả **điều đã được ghi nhận**. Policy `DENY` không tự suy ra server đã từ chối; một comparator truy cập được không tự suy ra probe khác cũng truy cập được. Đây là khác biệt mà validator chỉ kiểm tra ID không thể đánh giá.

Trong contract này, `EXPECTED_ACCESS` cần **cả** `function_policy=ALLOW` **và** `object_policy=ALLOW`, cùng protected effect đã xác nhận và liên kết đúng object/context. Quyền gọi một chức năng không tự cấp quyền đọc mọi object mà chức năng đó phục vụ. Một quyền `DENY` ở cấp bất kỳ loại trừ nhãn `EXPECTED_ACCESS`, nhưng để hỗ trợ vi phạm còn cần effect, control và bằng chứng liên quan. `DENIAL_OBSERVED` chỉ cần outcome bị từ chối đã đủ bằng chứng; thiếu policy/control không tự phủ định một denial đã ghi nhận hợp lệ.

Với các kết luận outcome cụ thể như `SUPPORTED_POLICY_VIOLATION`, `EXPECTED_ACCESS` hoặc `DENIAL_OBSERVED`, dẫn chiếu chính phải thuộc observation đang xét. Policy/control vẫn là bối cảnh cần thiết và được giữ đầy đủ ở báo cáo engine. Checker đối chiếu thêm assessment với typed facts, tính đầy đủ/liên kết của evidence và các mâu thuẫn thuộc contract. Ví dụ `DENIAL_OBSERVED` không phù hợp khi facts cho thấy protected effect đã ghi nhận và `denial_verified` là `false`.

Nếu proposal không qua checker, attempt lưu `proposal` nguyên assessment và references do model chọn, cùng `consistency.issues` mô tả lỗi và facts liên quan. Các ID hiển thị được ánh xạ về ID hồ sơ; assessment không bị viết lại. Retry feedback chỉ ra vấn đề cần giải quyết, không đưa nhãn engine vào để bắt model chép theo. `row_results[].last_proposal` giữ proposal gần nhất của mỗi hàng, còn `attempts` giữ lịch sử đầy đủ, kể cả lần sai trước khi retry thành công.

Đây là bộ kiểm tra hữu hạn dựa trên bản ghi có cấu trúc. Nó không kiểm chứng tính thật của capture, không thay thế analyst, và không phát hiện mọi cách diễn giải sai. Bất đồng thận trọng với engine không tự trở thành lỗi. Một proposal qua các checks vẫn cần được đánh giá về kỹ thuật và tác động thực tế.

### Retry, partial result và thời gian

Mỗi observation có tối đa **hai attempts**, tính cả lỗi schema, lỗi consistency và lần fallback transport. Chỉ observation bị lỗi được thử lại; các review đã được chấp nhận được giữ nguyên. Retry gửi `retry_feedback` với mã lỗi, trường sai và giá trị hợp lệ khi có; lỗi consistency gửi thêm issues/facts. V5.4.3 còn gửi `previous_proposal` nếu đã có proposal hợp lệ schema: đúng bốn trường do model trả, dùng alias cùng observation và giữ nguyên assessment. Payload không mang `agrees_with_classifier`, ID gốc hoặc nhãn cần chép. Context này được xóa khi chuyển observation. Văn bản lỗi chưa parse được không được đưa ngược vào prompt.

Với tối đa sáu probe, một review có tối đa **12 calls** nếu ngân sách thời gian còn đủ. `-Timeout` dùng chung cho cả review: thời gian đã dùng được trừ trước attempt tiếp theo. Timeout của thư viện HTTP là timeout thao tác socket, không phải bộ hẹn giờ hủy cứng toàn bộ quá trình. Server có thể tiếp tục generation sau khi client timeout.

Nếu một hàng thất bại nhưng các hàng khác thành công, `MODEL_PARTIAL_OFFLINE_FALLBACK` giữ lại các review thành công và kết quả offline của toàn bộ case. Không tự điền assessment model cho hàng lỗi hoặc hàng chưa gọi. Các số đếm giúp phân biệt rõ:

| Trường | Cách đọc |
|---|---|
| `selected_count` | Tối đa sáu hàng được chọn cho review này. |
| `sent_count` | Số hàng thực sự có attempt; không phải số request HTTP. |
| `reviewed_count` | Số hàng có phản hồi qua cả kiểm tra cấu trúc và consistency. |
| `failed_count` | Số hàng đã thử nhưng không có phản hồi hợp lệ. |
| `selected_not_attempted_count` | Số hàng đã chọn nhưng chưa thử, ví dụ dừng vì timeout hoặc lỗi kết nối. |
| `not_sent_count` | Tổng số probe chưa gửi, gồm cả phần không được chọn và phần đã chọn nhưng chưa thử. |
| `calls` | Số attempts HTTP/model đã thực hiện, bao gồm retry/fallback. |

Các số đếm mới dưới đây dùng **observation riêng biệt**, không cộng lại số attempts:

| Trường | Cách đọc |
|---|---|
| `structure_valid_count` | Hàng có ít nhất một proposal qua validator cấu trúc. |
| `consistency_checked_count` | Hàng có ít nhất một proposal đã được kiểm tra consistency; bằng `structure_valid_count`. |
| `consistency_rejected_count` | Hàng từng có proposal bị consistency checker từ chối. |
| `consistency_recovered_count` | Hàng từng bị từ chối nhưng cuối cùng có review được chấp nhận. |
| `unresolved_consistency_count` | Hàng từng bị từ chối và chưa có review được chấp nhận. |

Ví dụ, một hàng bị từ chối ở attempt đầu rồi được chấp nhận ở attempt thứ hai đóng góp **1** vào checked, rejected và recovered; đóng góp **0** vào unresolved, và **2** vào calls. Điều này giữ lại dấu vết lần sai thay vì làm biến mất nó khi retry thành công.

`row_results` ghi trạng thái và attempts cho từng hàng được chọn; `attempts` cấp cao giữ trace toàn review. Trace có observation ID, transport, HTTP status khi có, request/response hashes, metadata được cho phép và lỗi validation cụ thể. `repeated_response` chỉ ra model lặp lại cùng hash phản hồi trong các lần thử của một hàng.

### Phân biệt lỗi references với lỗi final response

Log V5.4.0 người dùng cung cấp đã đi đến kiểm tra references ở cả hai attempts, với cùng response hash. Thông báo chung `Unknown, cross-observation or duplicate model reference` không xác định ID hoặc trường cụ thể đã sai. Log đó không chứng minh JSON bị cắt, hết token hay lỗi kết nối. Vì vậy bản sửa tập trung vào giới hạn references theo từng observation và diagnostics chính xác; tăng token không được xem là lời giải mặc định cho lỗi ấy.

V5.4.3 phân biệt lỗi ID/schema với `REASONING_ONLY`, `EMPTY_FINAL`, `OUTPUT_LIMIT` hoặc envelope không hợp lệ. Nội dung reasoning/thinking không được đọc thay cho final message. `finish_reason: "length"` bị xử lý như đầu ra chưa hoàn tất ngay cả khi đoạn JSON tình cờ đóng đủ ngoặc. Các finish reason `content_filter`, `tool_calls`, `function_call` và native tool-call outputs cũng không được nhận làm kết quả cuối. Nhiều final message trong cùng native envelope được báo `MULTIPLE_FINAL_MESSAGES`; không ghép chúng thành một đoạn JSON mới.

Lỗi JSON tiếp tục có mã `INVALID_JSON` và thêm `validation_error.json_diagnostic`: loại lỗi, lý do dạng enum, offset/line/column nếu có, framing và độ dài văn bản được parse. Vị trí tính từ văn bản đã trim và bỏ một code fence bao ngoài hợp lệ. Chẩn đoán không lưu prose, khóa lạ hoặc đoạn reasoning. Duplicate key và số không hữu hạn vẫn bị từ chối; parser không lấy một object nằm giữa prose, không tự sửa dấu phẩy hoặc thêm dấu đóng.

`output_limit_evidence` ghi `SERVER_REPORTED` nếu có `finish_reason=length`; `AT_REQUESTED_CAP_ONLY` nếu số output token được báo chạm mức yêu cầu nhưng không có thông báo đó; `BELOW_REQUESTED_CAP` nếu số được báo thấp hơn; `NOT_REPORTED` nếu thiếu số. `AT_REQUESTED_CAP_ONLY` không tự từ chối một phản hồi hợp lệ hoặc khẳng định việc cắt đầu ra. `INVALID_JSON` có thể xảy ra với câu trả lời rất ngắn; cần đọc đúng metadata của attempt lỗi.

V5.4.3 giữ tên `MODEL_STRUCTURE_VALID` cho lượt hoàn tất, nhưng một accepted review phải qua thêm consistency checks. Đọc `consistency_status` cùng top-level status:

| `consistency_status` | Điều kiện |
|---|---|
| `ISSUES_REMAIN` | Có ít nhất một hàng từng bị consistency từ chối và chưa có review được chấp nhận. |
| `CHECKS_PASSED` | Tất cả hàng được chọn đã có review được chấp nhận. |
| `NOT_COMPLETE` | Đã kiểm tra ít nhất một proposal, không còn lỗi consistency chưa giải quyết, nhưng chưa nhận đủ các hàng đã chọn. |
| `NOT_CHECKED` | Chưa có proposal nào đi qua bước consistency. |

Nếu lỗi kết thúc là consistency và không có hàng nào được chấp nhận, status là `MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK`. Có kết quả thành công một phần thì dùng `MODEL_PARTIAL_OFFLINE_FALLBACK`. Nếu lỗi kết thúc thuộc loại khác, top-level status có thể phản ánh loại lỗi ấy; `unresolved_consistency_count` và `ISSUES_REMAIN` vẫn cho biết các vấn đề consistency còn lại.

`MODEL_STRUCTURE_VALID` + `CHECKS_PASSED` không hàm ý mọi probe của case đã được gửi; đọc thêm `not_sent_count`. Nó cũng không xác nhận mọi suy luận của model đúng. `agrees_with_classifier` chỉ là phép so sánh hai kết quả và không quyết định việc chấp nhận proposal.

## 5. Benchmark offline hiện tại

Answer key của `benchmark_cases.py` do tác giả fixture khai báo ngoài `doc`. Case IDs trong input là các mã trung tính. Engine không được gọi để tự sinh expected labels. Bộ test có 46 tình huống và 47 probe labels; một tình huống chứa hai probe mâu thuẫn. Control observations không được tính thêm vào mẫu accuracy.

Các nhóm có trong suite gồm truy cập private cùng/khác tenant, chia sẻ/public hợp lệ, tenant admin có phạm vi, quyền đọc khác quyền sửa/xóa, function denial, HTTP 200 không có protected effect, HTTP 403 vẫn có protected effect, identity/context sai, control thiếu, policy chưa đủ, hash sai, JSON type mismatch và comparator mâu thuẫn.

| Chỉ số | Kết quả kiểm thử hiện tại | Diễn giải |
|---|---:|---|
| Trạng thái khớp expected | 47/47 | Bao gồm expected abstention/conflict. |
| Known synthetic positives | 17 | Nhãn thế giới mô phỏng do fixture author đặt. |
| Supported positives | 12 | Đủ contract evidence để hỗ trợ candidate. |
| Positive abstentions | 5 | Cố ý bỏ evidence cần thiết khỏi ca dương; classifier phải abstain. |
| Known negatives | 10 | Expected access hoặc denial đã ghi nhận. |
| False positives | 0/10 | Bộ ca âm nhỏ của bản này. |
| Undetermined binary truth | 20 | Không đưa vào mẫu số precision/FPR nhị phân. |
| Precision | 12/12 = 100% | Chỉ trên các prediction thuộc tập có binary truth; không phải model accuracy. |
| Recall gồm abstention | 12/17 = 70,59% | Không loại 5 ca dương thiếu evidence khỏi mẫu số. |
| Decision coverage | 22/47 = 46,81% | Chỉ supported/expected access/denial được tính là quyết định; 25 observation còn lại abstain/conflict. |

Nhờ cách tính này, **triage khớp 100% không bị đánh tráo thành phát hiện 100%**. Khi engine từ chối kết luận vì thiếu evidence trong một ca dương, nó vừa làm đúng contract triage, vừa không phát hiện được ca đó theo metric recall đầy đủ.

Bộ fixture cố định được viết cho phiên bản này, không phải holdout từ một benchmark độc lập bên ngoài. Kết quả chưa chứng minh tổng quát hóa sang ứng dụng khác. Unit tests kiểm tra các hành vi dữ liệu, memory, model adapter và đóng gói; số lượng test không quy đổi thành tỷ lệ tìm bug.

## 6. `model-compare` đo được gì?

Hai điều kiện dùng **một snapshot evidence đã đọc**, cùng một model ID và cùng các sự kiện có cấu trúc. Baseline bỏ memory ranking và reference guidance bổ sung; augmented thêm chúng. Mỗi điều kiện có tối đa sáu probe, hai attempts/probe và ngân sách timeout riêng, nên một comparison có tối đa **24 request model** nếu đủ thời gian. Số thực tế thường thấp hơn khi mỗi hàng thành công ngay hoặc khi công việc dừng sớm.

Report ghi model status, response/request hashes, latency, schema validity, consistency counts, số hàng được chấp nhận và sự đồng ý với classifier. Khi đánh giá, xem cả proposal đầu tiên, retries và unresolved issues; chỉ đọc accepted reviews sẽ bỏ qua những lỗi đã được sửa ở attempt sau. Nếu hai điều kiện có coverage khác nhau, đọc khác biệt đó trước khi so thời gian hoặc số agreement. Đây là dữ liệu chẩn đoán prompt. Input đã chứa evidence gaps, valid-control counts, conflicts và check options do engine suy ra; vì vậy comparison **không kiểm tra khả năng AI tự nhận diện từ raw evidence**. Dù không gửi expected label, cũng không được tuyên bố đây là đánh giá model độc lập.

`ground_truth_accuracy` trong report được đặt `null`. Các lượt native V5.4.1/V5.4.2 do người dùng cung cấp không phải lượt đo V5.4.3. Trong môi trường build, tests với phản hồi dựng sẵn kiểm tra adapter, consistency checker và xử lý lỗi; chúng không đo xác suất Qwen thật sẽ tự trả đúng hoặc sửa được lỗi. Đọc `TEST_RESULTS.md` để biết chính xác môi trường và các lần kiểm tra đã chạy.

## 7. Cách thu thập kết quả thực tế tiếp theo

Với các hồ sơ được phép nghiên cứu, lưu riêng nhãn xác nhận bởi analyst và kết quả AI trước khi xem nhãn. Để so các phiên bản, giữ tập đánh giá cố định, tách khỏi case dùng điều chỉnh guidance, và ghi cả các case chưa đủ bằng chứng. Đo thêm thời gian analyst phải đọc/sửa kết quả, số lần đề xuất hữu ích, false positives và số kết luận bị rút sau khi thêm đối chứng.

Mục tiêu tiết kiệm 30% thời gian, tìm report hợp lệ hoặc giảm duplicate cần kiểm chứng trong quy trình thực tế; V5.4.3 chưa đo những kết quả đó. Phản hồi hữu ích chỉ cải thiện thứ tự công việc trong cơ chế đã mô tả, không thay đổi trọng số Qwen.

Nguồn khái niệm quyền và ma trận: [OWASP Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html), [OWASP BOLA](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) và [OWASP BFLA](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/). Các tier, trạng thái, memory và metrics ở trên là contract của implementation V5.4.3, không phải tiêu chuẩn mà OWASP chứng nhận.
