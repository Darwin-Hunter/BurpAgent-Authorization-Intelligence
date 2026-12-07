# Định dạng hồ sơ authorization V5.4

Nguồn quy định có thể thực thi là `authz_core.validate_case`, `policy_record` và `observation_record`. Tài liệu này giải thích cách chuẩn bị một bundle mà engine đọc được. Một bundle gồm `case.json` và các receipt JSON được trỏ đến trong mảng `evidence`.

**Receipt là bản ghi metadata do người chuẩn bị hồ sơ tạo.** V5.4 kiểm tra tính toàn vẹn và việc liên kết receipt với case; nó chưa đối chiếu receipt với raw HTTP, video, audit log hoặc ứng dụng thật. Giữ các bản ghi gốc cùng bảng ánh xạ alias trong kho nghiên cứu của bạn để analyst khác có thể kiểm tra. Đừng coi việc tạo receipt là một lần kiểm chứng lỗ hổng.

## 1. Tệp khởi đầu

- `examples/demo/case.json`: bundle tổng hợp đầy đủ để thử chương trình.
- `examples/analyst-template.json`: khung khai báo để ghi hồ sơ riêng; các giá trị chưa được kiểm chứng phải giữ trạng thái chưa biết.

Sao chép template sang một thư mục mới, ví dụ `Local Model\authz_v54\cases\project01\case001\case.json`. Đường dẫn thư mục Windows được phép có dấu cách. Đường dẫn receipt bên trong JSON phải theo quy tắc ở mục 5.

Một case có đúng các trường cấp cao sau:

| Trường | Ý nghĩa |
|---|---|
| `schema` | Giá trị cố định `burpagent-authz-case-v54/1`. |
| `project_id` | Alias cho project; cũng tham gia tách vùng nhớ feedback. |
| `case_id` | Alias của hồ sơ trong project. |
| `context_id` | Snapshot quyền gồm tài khoản, tenant, roles, ownership, grants và chính sách đang xét. |
| `dataset` | `synthetic` hoặc `analyst`. Nhãn dữ liệu không chứng minh tính đúng của dữ liệu. |
| `principals` | Các tài khoản/định danh đã khai báo. |
| `objects` | Các tài nguyên/đối tượng đã khai báo. |
| `policy` | Rule quyền và cách kết hợp. |
| `observations` | Các ghi nhận probe hoặc control. |
| `evidence` | Index các receipt tương đối, loại bản ghi và hash. |

Không thêm keys tự do như URL, cookie, request body, `expected_result` hoặc `ground_truth` vào case. Parser từ chối trường lạ. Alias có 1–64 ký tự, bắt đầu bằng chữ hoặc số; các ký tự còn lại thuộc chữ ASCII, số, `_`, `.`, `-`. Dùng alias thay cho email, token hay URL.

## 2. Tài khoản, đối tượng và chính sách

```json
{
  "principals": [
    {"id": "U001", "tenant_id": "T001", "roles": ["member"]},
    {"id": "U002", "tenant_id": "T001", "roles": ["member"]}
  ],
  "objects": [
    {"id": "X001", "type": "document", "tenant_id": "T001", "owner_id": "U001"}
  ],
  "policy": {
    "complete": false,
    "combining": "conflict",
    "evidence_id": "E-policy",
    "rules": [
      {
        "id": "R001",
        "level": "function",
        "effect": "allow",
        "actions": ["read"],
        "resource_type": "document",
        "subject": {"kind": "any"},
        "tenant_scope": "any"
      },
      {
        "id": "R002",
        "level": "object",
        "effect": "allow",
        "actions": ["read"],
        "resource_type": "document",
        "subject": {"kind": "owner"},
        "tenant_scope": "same"
      }
    ]
  }
}
```

Đây là đoạn trích các phần của case, chưa phải một file case đầy đủ. Ví dụ cố ý đặt `complete: false`: với U002, chưa có rule object khớp nên quyền object còn `UNKNOWN`. Nếu đã xác nhận toàn bộ quyền liên quan chỉ gồm các rule đã ghi và ứng dụng mong đợi mặc định từ chối, có thể khai báo `complete: true`. Khi đó absence của rule khớp được diễn giải thành `DENY` ở từng level.

### Hai mức quyền

- `function`: principal có quyền thực hiện chức năng/hành động loại này hay không.
- `object`: principal có quyền áp dụng hành động ấy lên đối tượng đang xét hay không.

Engine đánh giá riêng từng mức. Cả hai `ALLOW` mới cho verdict tổng `ALLOW`. Một mức `DENY` làm verdict tổng `DENY`, trừ khi tồn tại mức `CONFLICT`. Nếu function bị từ chối, category được ghi là `BFLA`; nếu function cho phép nhưng object từ chối, category là `BOLA`. Đây là cách phân loại trong contract của bản này, không phải kết luận tác động hay điểm severity.

Phân biệt này tương ứng với [OWASP API1:2023 BOLA](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) và [OWASP API5:2023 BFLA](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/).

### Điều kiện của một rule

| Trường | Giá trị |
|---|---|
| `level` | `function` hoặc `object`. |
| `effect` | `allow` hoặc `deny`. |
| `actions` | Một hoặc nhiều giá trị: `read`, `update`, `delete`, `create`, `invoke`. |
| `resource_type` | Trùng `objects[].type`, hoặc `*`. |
| `tenant_scope` | `same` yêu cầu tenant principal trùng tenant object; `any` không thêm điều kiện này. |
| `object_ids` | Trường tùy chọn: danh sách object đã khai báo mà rule áp dụng. |
| `subject` | Một trong các kiểu bên dưới. |

| Subject | Cách khớp |
|---|---|
| `{"kind":"any"}` | Mọi principal đã khai báo trong case. Không tự đại diện cho người dùng Internet ẩn danh. |
| `{"kind":"owner"}` | `object.owner_id` trùng principal. `owner_id: null` không khớp principal nào. |
| `{"kind":"tenant_member"}` | Tenant của principal trùng tenant của object. |
| `{"kind":"principal","id":"U002"}` | Một principal cụ thể đã khai báo. |
| `{"kind":"role","name":"admin"}` | Principal có đúng tên role đó trong mảng `roles`. |

`admin` không tự có quyền gì. Muốn tenant admin truy cập object trong tenant, khai báo rule role tương ứng và `tenant_scope: "same"`. Muốn chia sẻ X001 cho U002 chỉ để đọc, dùng subject principal, `actions: ["read"]`, `object_ids: ["X001"]`. Quyền đọc không tự cấp quyền sửa/xóa. Khác owner hoặc khác tenant không tự là vi phạm nếu có grant hợp lệ.

Mỗi principal hiện chỉ có một `tenant_id`; schema chưa mô tả đầy đủ membership đa tenant, thời hạn grant hay cây role kế thừa. Chuẩn hóa quyền có hiệu lực vào snapshot đang xét và tạo context mới khi quyền đổi. Các trường thời hạn hoặc ACL phức tạp chưa có trong schema phải được analyst xác minh trước khi chuyển thành rule có hiệu lực.

### Kết hợp rule

- `combining: "conflict"`: các rule allow và deny cùng khớp ở một level tạo `CONFLICT`.
- `combining: "deny_overrides"`: cùng tình huống ấy cho `DENY`.
- Không có rule khớp: `DENY` khi `complete: true`; `UNKNOWN` khi `complete: false`.

`complete` áp dụng chung cho cả hai level trong case. Không thể đặt true cho object nhưng bỏ mặc định function chưa được mô tả. Không suy từ thứ tự rule rằng rule sau ghi đè rule trước.

## 3. Ghi nhận probe và control

Mỗi observation có đúng các trường dưới đây:

```json
{
  "id": "O002",
  "principal_id": "U002",
  "object_id": "X001",
  "action": "read",
  "context_id": "CTX001",
  "role": "probe",
  "session_valid": null,
  "identity_verified": null,
  "object_binding_verified": null,
  "effect": "unknown",
  "effect_target_id": null,
  "effect_verified": null,
  "denial_verified": null,
  "http_status": null,
  "control_ids": ["O001"],
  "evidence_id": "E-O002"
}
```

Các trường boolean nhận `true`, `false`, hoặc `null`; không dùng chuỗi `"true"` hay số `1`. `http_status` là số nguyên 100–599 hoặc `null`. `principal_id`, `object_id` phải có trong case. `effect_target_id` chỉ ra object thực sự gắn với hiệu ứng quan sát được; một ID khác object đang xét không chứng minh crossing của object đang xét.

| Trường | Chỉ ghi true khi có cơ sở từ bản ghi thực tế |
|---|---|
| `session_valid` | Phiên tài khoản còn hợp lệ tại thời điểm ghi nhận. |
| `identity_verified` | Đã đối chiếu principal thực sự của phiên, thay vì suy từ tên file hoặc nhãn proxy. |
| `object_binding_verified` | Nội dung hay tác động được gắn đúng object đang xét. |
| `effect_verified` | Đã kiểm tra protected representation hoặc trạng thái/readback phù hợp với action. |
| `denial_verified` | Đã đối chiếu outcome là từ chối hành động đang xét. |

Với `read`, hiệu ứng được dùng để hỗ trợ truy cập là `effect: "protected_read"`, `effect_verified: true` và `effect_target_id` đúng object. Với các action còn lại, contract yêu cầu `effect: "state_change"` và xác minh trạng thái phù hợp. Một lời nhắn “accepted” hoặc job ID chưa đủ xác nhận state change. Schema này chưa biểu diễn chi tiết toàn bộ lifecycle tạo resource mới; `create` vẫn cần object alias và trạng thái đã được analyst đối chiếu.

`effect: "none"` cùng `denial_verified: true` biểu diễn một outcome từ chối được ghi nhận. HTTP 200 có thể chứa trang lỗi hoặc SPA shell; HTTP 403 cũng có thể chứa dữ liệu được bảo vệ. Engine không quyết định access/denial chỉ từ status code.

Đối chứng đủ điều kiện phải có `role: "control"`, principal khác probe, cùng object/action/context, policy cho phép ở cả hai mức, danh tính và binding hợp lệ, effect phù hợp và receipt khớp. Nếu comparator có capture mâu thuẫn trong cùng context, probe tham chiếu nó cũng được đánh dấu mâu thuẫn. Comparator receipt bị thay đổi không bị che đi bởi một comparator khác hợp lệ.

Không dùng cùng context cho các quan sát ở hai snapshot quyền khác nhau. Các bản ghi cùng principal/object/action/context vừa khẳng định truy cập thành công vừa khẳng định từ chối cần được đối chiếu lại; engine không chọn riêng bản ghi có lợi cho giả thuyết.

## 4. Receipt phải liên kết chính xác điều gì?

Policy receipt có dạng:

```json
{
  "schema": "burpagent-authz-policy-record-v54/1",
  "dataset": "analyst",
  "project_id": "P001",
  "case_id": "C001",
  "context_id": "CTX001",
  "principals": [],
  "objects": [],
  "policy": {}
}
```

Thay ba giá trị rỗng cuối bằng **toàn bộ các giá trị tương ứng trong case**, kể cả `policy.evidence_id`. Ví dụ trên mô tả cấu trúc, không phải receipt sử dụng được.

Observation receipt có dạng:

```json
{
  "schema": "burpagent-authz-observation-record-v54/1",
  "dataset": "analyst",
  "project_id": "P001",
  "case_id": "C001",
  "context_id": "CTX001",
  "observation": {}
}
```

`observation` phải chứa toàn bộ observation tương ứng, kể cả `control_ids`, `evidence_id`, các giá trị `null` và context của chính observation. `context_id` ở ngoài là context của case. Mỗi policy/observation dùng evidence ID riêng.

Engine kiểm tra cả SHA-256 của byte file và nội dung JSON có kiểu dữ liệu. `true` khác `1`. Thứ tự keys của object không quan trọng với so sánh nội dung; thứ tự phần tử mảng vẫn quan trọng. Đổi cách xuống dòng hoặc khoảng trắng làm thay đổi hash byte, dù JSON còn cùng ý nghĩa. Sau một thay đổi hồ sơ đã được analyst xác nhận, tạo bản receipt mới và tính hash từ bytes mới; giữ provenance của phiên bản cũ trong kho nghiên cứu riêng.

## 5. Index evidence

```json
{
  "id": "E-policy",
  "kind": "policy",
  "path": "evidence/policy.json",
  "sha256": "64-ky-tu-hex-thuong-cua-file-thuc-te"
}
```

Giá trị hash ở trên là mô tả, phải thay bằng đúng 64 ký tự `0-9a-f`. Với observation, `kind` là `observation`.

`path` tính từ thư mục chứa `case.json`, dùng `/`, tên ASCII đơn giản, không absolute path, `..`, `.`, backslash hoặc symlink. Một file receipt không được lớn hơn 2 MiB. Khi gửi/copy một case giữa các thư mục, giữ cả các file được tham chiếu.

Tính hash bằng PowerShell:

```powershell
(Get-FileHash -LiteralPath 'C:\duong-dan-case\evidence\policy.json' -Algorithm SHA256).Hash.ToLowerInvariant()
```

### Đóng gói receipt từ các giá trị analyst đã khai báo

Để tránh chép sai cấu trúc, có thể lưu đoạn dưới thành `make_analyst_records.py` **ở thư mục làm việc riêng**. Nó sao chép nguyên các giá trị đã có và tạo `case-recorded.json`; nó không đọc capture gốc, không xác nhận một giá trị nào, và không đổi các trường `null`/`false` thành `true`. Dùng thư mục case mới chưa có `evidence`.

```python
import json
import sys
from pathlib import Path

case_path = Path(sys.argv[1]).resolve()
module_dir = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(module_dir))
from authz_core import load_case, policy_record, observation_record, digest

doc = load_case(case_path)
if doc["dataset"] != "analyst":
    raise ValueError("This packaging example requires dataset=analyst")
if doc["evidence"]:
    raise ValueError("Use a fresh analyst case with evidence=[]")

output = case_path.parent / "case-recorded.json"
if output.exists():
    raise FileExistsError(output)
records = [(doc["policy"]["evidence_id"], "policy", policy_record(doc))]
records += [(obs["evidence_id"], "observation", observation_record(doc, obs))
            for obs in doc["observations"]]
if len({row[0] for row in records}) != len(records):
    raise ValueError("Use one distinct evidence ID per receipt")

directory = case_path.parent / "evidence"
directory.mkdir(exist_ok=False)
for index, (identifier, kind, record) in enumerate(records):
    relative = f"evidence/record-{index:03d}.json"
    raw = json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8")
    with (case_path.parent / relative).open("xb") as stream:
        stream.write(raw)
    doc["evidence"].append({"id": identifier, "kind": kind,
                            "path": relative, "sha256": digest(raw)})
with output.open("x", encoding="utf-8") as stream:
    json.dump(doc, stream, ensure_ascii=False, indent=2)
print(output)
```

Ví dụ chạy bằng Python đã chọn khi cài đặt:

```powershell
& 'C:\duong-dan-Python\python.exe' `
    'C:\duong-dan-case\make_analyst_records.py' `
    'C:\duong-dan-case\case.json' `
    "$HOME\Downloads\Local Model\Unified54"
```

Sau đó phân tích `case-recorded.json`. Nếu danh tính/effect còn `null`, kết quả phải tiếp tục phản ánh thiếu bằng chứng dù các receipt đã khớp hash. Đó là hành vi đúng.

## 6. Các giới hạn kích thước trong schema

| Mục | Giới hạn |
|---|---:|
| File case hoặc mỗi receipt JSON | 2 MiB |
| Principals | 1–40 |
| Objects | 1–40 |
| Roles mỗi principal | 0–12 |
| Policy rules | 0–200 |
| Observations | 0–200 |
| Evidence entries | 0–201 |
| Control IDs mỗi observation | 0–12 |
| Số ô của ma trận | Tối đa 5.000 |

Một case có thể chưa có observations để xem ma trận chính sách; khi đó Qwen không có probe để review. Parser từ chối duplicate JSON keys, giá trị số không hữu hạn và nhiều kiểu dữ liệu sai. Giới hạn này giúp mỗi snapshot đủ nhỏ để đọc, đối chiếu và kiểm tra rõ ràng.

## 7. Checklist về chất lượng dữ liệu

Trước khi coi một kết quả là đáng đưa vào báo cáo, đối chiếu: principal thực sự; snapshot quyền; object/action chính xác; share hoặc public grant có hiệu lực; protected effect hoặc state readback; comparator phù hợp; và nguồn ghi nhận độc lập với mô tả của model. Kết quả `SUPPORTED_POLICY_VIOLATION` vẫn chỉ có nghĩa các **bản ghi đã nộp** đáp ứng contract phân tích này.

Tham khảo khái niệm ma trận quyền tại [OWASP Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html). Dùng [CWE-639](https://cwe.mitre.org/data/definitions/639.html) khi nguyên nhân phù hợp với bypass qua khóa do người dùng kiểm soát; không tự đồng nhất mọi lỗi BOLA/BFLA với CWE này.
