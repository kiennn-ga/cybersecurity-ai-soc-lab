"""Lab-only JSON echo with atomic SQLite evidence; no Splunk/VM/LLM calls."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sqlite3
import threading


# Bảng hợp đồng cho bốn rule core: (tầng xử lý, chuỗi MITRE, EventCode hợp lệ).
# Tầng alert/priority chỉ phục vụ triage, chưa phải kết luận độc hại.
RULES = {
    "PS-001": ("alert", "T1059.001;T1105", {1, 4104}),
    "BF-001": ("alert", "T1110.001", {4625}),
    "CD-001": ("priority", "T1003;T1003.001", {1, 10}),
    "PERSIST-REVIEW": ("review", "T1053.005;T1547.001", {1, 13, 4698}),
}
# Các field chuỗi mà mọi result phải có; receiver không tự điền field bị thiếu.
COMMON_STRINGS = (
    "schema_version", "rule_id", "tier", "verdict", "technique", "host", "User",
    "Image", "CommandLine", "ParentImage", "ParentCommandLine", "event_key",
)
# Chặn tên field secret phổ biến ở mọi mức lồng nhau. Danh sách này không phát
# hiện được mật khẩu/token nằm bên trong CommandLine hoặc một đoạn text tùy ý.
SECRET_KEYS = {"password", "passwd", "token", "access_token", "api_key",
               "authorization", "cookie", "secret", "refresh_token"}


class InvalidPayload(ValueError):
    """Only static diagnostics/field names, never payload values."""


def utc_now():
    # Giờ nhận request dùng UTC; không dùng giờ này thay thời gian event bị thiếu.
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def compact(value):
    # JSON gọn để lưu/trả lời, giữ tiếng Việt và không xuất NaN/Infinity.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def strict_json(raw):
    # json.loads mặc định có thể nhận key trùng và một số số đặc biệt.
    # Các callback bên dưới từ chối chúng để tránh hiểu payload theo nhiều cách.
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InvalidPayload("duplicate_json_key")
            result[key] = value
        return result

    def bad_constant(_):
        raise InvalidPayload("nonfinite_json_number")

    def decimal_value(value):
        # Dùng Decimal khi đọc JSON để kiểm định dạng trước khi đổi sang float.
        if "e" in value.lower():
            raise InvalidPayload("exponent_not_supported")
        return Decimal(value)

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant,
                          parse_float=decimal_value)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InvalidPayload("invalid_json") from exc


def text_field(row, field):
    # strip chỉ dùng kiểm chuỗi rỗng; giá trị nguồn trả về vẫn được giữ nguyên.
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise InvalidPayload("required_string:" + field)
    return value


def number_field(row, field, integer=False):
    # Count/EventCode phải là số nguyên; epoch cho phép phần thập phân.
    # Chấp nhận chuỗi số từ search và số JSON, nhưng không ép kiểu tùy tiện.
    value = row.get(field)
    pattern = r"[0-9]+" if integer else r"[0-9]+(?:\.[0-9]+)?"
    # bool is an int subclass; never accept it as a measurement.
    if isinstance(value, bool) or not isinstance(value, (str, int, Decimal)):
        raise InvalidPayload("invalid_number:" + field)
    if not re.fullmatch(pattern, str(value)):
        raise InvalidPayload("invalid_number:" + field)
    try:
        parsed = Decimal(value)
        if not parsed.is_finite() or parsed < 0:
            raise InvalidPayload("invalid_number:" + field)
        result = int(parsed) if integer else float(parsed)
        if not integer and not Decimal(str(result)).is_finite():
            raise InvalidPayload("invalid_number:" + field)
        return result
    except (InvalidOperation, OverflowError, ValueError) as exc:
        raise InvalidPayload("invalid_number:" + field) from exc


def reject_secrets(value):
    # Duyệt cả dict/list lồng nhau trước khi cho phép lưu raw payload hợp lệ.
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in SECRET_KEYS:
                raise InvalidPayload("secret_field_not_allowed")
            reject_secrets(item)
    elif isinstance(value, list):
        for item in value:
            reject_secrets(item)
    elif isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeError as exc:
            raise InvalidPayload("invalid_unicode") from exc


def array_field(row, field):
    # Mảng BF có thể đến dưới dạng JSON array hoặc chuỗi chứa JSON array.
    value = row.get(field)
    if isinstance(value, str):
        value = strict_json(value)
    if not isinstance(value, list):
        raise InvalidPayload("required_array:" + field)
    return value


def validate(payload):
    """Accept a direct synthetic result or an envelope with exactly one result."""
    # Luồng chuẩn hóa: tách result -> kiểm field chung -> kiểm rule -> correlation.
    # Không nhận batch nhiều dòng trong một result; mỗi POST là một quan sát.
    if not isinstance(payload, dict):
        raise InvalidPayload("required_object")
    try:
        reject_secrets(payload)
    except RecursionError as exc:
        raise InvalidPayload("excessive_nesting") from exc
    row = payload.get("result") if "result" in payload else payload
    if not isinstance(row, dict):
        raise InvalidPayload("required_single_result_object")
    # Unknown fields remain in the original evidence, never execute them.
    out = {field: text_field(row, field) for field in COMMON_STRINGS}
    rule = out["rule_id"]
    if rule not in RULES:
        raise InvalidPayload("unknown_rule_id")
    tier, techniques, codes = RULES[rule]
    if (out["schema_version"] != "1.0" or out["tier"] != tier
            or out["technique"] != techniques or out["verdict"] != "needs_context"):
        raise InvalidPayload("rule_metadata_mismatch")
    # Chỉ kiểm hình thức key. Adapter tương lai phải tạo hash đúng từ nguồn;
    # receiver không có đủ dữ liệu ở đây để tính lại và xác minh identity.
    if not re.fullmatch(r"v1:[0-9a-f]{64}", out["event_key"]):
        raise InvalidPayload("invalid_event_key")
    out["_time"] = number_field(row, "_time")
    out["EventCode"] = number_field(row, "EventCode", integer=True)
    if out["EventCode"] not in codes:
        raise InvalidPayload("event_code_mismatch")
    if rule != "BF-001" and out["host"].strip().lower() == "n/a":
        raise InvalidPayload("event_host_missing")
    if rule == "BF-001":
        # Bucket cố định 300 giây: đủ >=5 failure và mọi event thuộc [start,end).
        # Đây là kiểm payload, không chứng minh lịch Splunk đã lấy đủ bucket.
        for field in ("src_ip", "domain"):
            out[field] = text_field(row, field)
        for field in ("host", "src_ip", "User"):
            if out[field].strip().lower() in {"n/a", "-"}:
                raise InvalidPayload("bf_identity_missing:" + field)
        out["failed_events"] = number_field(row, "failed_events", integer=True)
        for field in ("bucket_start", "first_seen", "last_seen"):
            out[field] = number_field(row, field)
        start, first, last = (out[f] for f in ("bucket_start", "first_seen", "last_seen"))
        if (out["failed_events"] < 5 or start % 300 != 0 or out["_time"] != start
                or not start <= first <= last < start + 300):
            raise InvalidPayload("invalid_bf_bucket")
        types = array_field(row, "logon_types")
        if not types or any(type(v) is not int or v not in (3, 10) for v in types):
            raise InvalidPayload("invalid_logon_types")
        packages = array_field(row, "authentication_packages")
        if any(not isinstance(v, str) or not v.strip() for v in packages):
            raise InvalidPayload("invalid_authentication_packages")
        out["logon_types"] = sorted(set(types))
        out["authentication_packages"] = sorted(set(packages))
    elif rule == "CD-001":
        # Chỉ nhận nhánh candidate ưu tiên; priority=medium vẫn cần ngữ cảnh.
        out["candidate_alert"] = number_field(row, "candidate_alert", integer=True)
        for field in ("signal", "priority", "TargetImage", "GrantedAccess"):
            out[field] = text_field(row, field)
        expected_signal = ("suspicious_dump_command" if out["EventCode"] == 1
                           else "lsass_memory_or_handle_access")
        if (out["candidate_alert"] != 1 or out["priority"] != "medium"
                or out["signal"] != expected_signal):
            raise InvalidPayload("invalid_credential_metadata")
    elif rule == "PERSIST-REVIEW":
        # Giữ review kể cả task marker/benign; không đổi thành verdict tấn công.
        for field in ("activity_type", "priority", "TaskName", "TaskContent", "TargetObject", "Details"):
            out[field] = text_field(row, field)
        allowed = {1: {"scheduled_task_command", "registry_run_command"},
                   13: {"registry_run_value_set"}, 4698: {"scheduled_task_created"}}
        if out["priority"] != "review" or out["activity_type"] not in allowed[out["EventCode"]]:
            raise InvalidPayload("invalid_persistence_metadata")
    # Correlation is optional; never synthesize an absent SID or search name.
    correlation = {}
    if "result" in payload:
        for field in ("sid", "search_name"):
            if field in payload:
                correlation[field] = text_field(payload, field)
    return out, correlation


class Ledger:
    """A request and its unique-key decision commit together, including duplicates."""

    def __init__(self, path, run_id, evidence_kind):
        # DB phải nằm ngoài Git (ví dụ logs/). Mở lại cùng file sẽ giữ các key cũ;
        # run_id mới chỉ phân biệt phiên nhận, không reset chống trùng.
        self.path = Path(path)
        self.run_id = run_id
        self.evidence_kind = evidence_kind
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise sqlite3.DatabaseError("unsupported ledger version")
            db.execute("PRAGMA journal_mode=WAL")
            # requests: mọi POST ghi được, kể cả duplicate/rejected.
            # events: mỗi event_key duy nhất, trỏ về request đầu tiên được nhận.
            db.executescript("""
                CREATE TABLE IF NOT EXISTS requests (
                    id INTEGER PRIMARY KEY, received_utc TEXT NOT NULL,
                    run_id TEXT NOT NULL, evidence_kind TEXT NOT NULL,
                    http_status INTEGER NOT NULL, outcome TEXT NOT NULL,
                    body_sha256 TEXT NOT NULL, body_bytes INTEGER NOT NULL,
                    event_key TEXT, raw_body BLOB, normalized_json TEXT,
                    correlation_json TEXT, error_code TEXT);
                CREATE TABLE IF NOT EXISTS events (
                    event_key TEXT PRIMARY KEY, first_request_id INTEGER NOT NULL
                    REFERENCES requests(id));
                PRAGMA user_version=1;
            """)

    @contextmanager
    def connect(self):
        # Mỗi thao tác có connection riêng để các HTTP thread không dùng chung.
        # with db commit khi thành công, rollback khi lỗi; finally luôn đóng DB.
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db
        finally:
            db.close()

    def record(self, raw, status, error=None, normalized=None, correlation=None):
        key = normalized["event_key"] if normalized else None
        with self.connect() as db:
            # Giành quyền ghi trước khi thêm request và key. Hai bước cùng một
            # transaction: lỗi giữa chừng không để lại evidence ghi dở.
            db.execute("BEGIN IMMEDIATE")
            # Request sai chỉ lưu hash/độ dài/chẩn đoán, không lưu raw_body.
            cursor = db.execute(
                "INSERT INTO requests(received_utc,run_id,evidence_kind,http_status,outcome,"
                "body_sha256,body_bytes,event_key,raw_body,normalized_json,correlation_json,error_code) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (utc_now(), self.run_id, self.evidence_kind, status, "rejected" if error else "accepted",
                 hashlib.sha256(raw).hexdigest(), len(raw), key, raw if normalized else None,
                 compact(normalized) if normalized else None,
                 compact(correlation) if normalized else None, error))
            request_id = cursor.lastrowid
            outcome = "rejected"
            if normalized:
                # PRIMARY KEY quyết định unique ngay cả khi nhiều POST đồng thời.
                # Key cũ vẫn có request riêng để đếm duplicate và xem count đổi.
                inserted = db.execute(
                    "INSERT INTO events(event_key,first_request_id) VALUES(?,?) "
                    "ON CONFLICT(event_key) DO NOTHING", (key, request_id)).rowcount
                outcome = "accepted" if inserted else "duplicate"
                db.execute("UPDATE requests SET outcome=? WHERE id=?", (outcome, request_id))
        # Đã ra khỏi transaction và commit thành công mới trả kết quả cho HTTP.
        return {"status": outcome, "request_id": request_id, "event_key": key}

    def summary(self):
        # Tổng tích lũy của DB qua mọi run_id; không bao gồm POST không ghi được
        # do storage lỗi. Các lỗi đó chỉ được đếm riêng trong tiến trình server.
        with self.connect() as db:
            rows = dict(db.execute("SELECT outcome,count(*) FROM requests GROUP BY outcome"))
            unique = db.execute("SELECT count(*) FROM events").fetchone()[0]
        return {"recorded_posts": sum(rows.values()), "valid_posts": rows.get("accepted", 0) + rows.get("duplicate", 0),
                "unique_events": unique, "duplicate_posts": rows.get("duplicate", 0),
                "rejected_posts": rows.get("rejected", 0)}


class EchoServer(ThreadingHTTPServer):
    # Khi đóng server, chờ các handler đang chạy; không bỏ thread giữa lúc ghi.
    daemon_threads = False
    block_on_close = True

    def __init__(self, address, ledger, max_body=1048576):
        self.ledger, self.max_body = ledger, max_body
        # Lock chỉ bảo vệ counter trong RAM; chống trùng thật dựa vào SQLite.
        self.counter_lock = threading.Lock()
        self.posts_seen = self.storage_errors = 0
        super().__init__(address, EchoHandler)

    def get_request(self):
        # Hạn chế thời gian chờ client gửi body để một kết nối không chờ mãi.
        sock, address = super().get_request()
        sock.settimeout(10)
        return sock, address


class EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Do not log URLs, headers, payloads, peer identity or credentials.

    def reply(self, status, value):
        data = compact(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(data)
        except OSError:
            pass  # Commit can succeed even if the client never receives its ACK.

    def do_GET(self):
        # Health chỉ báo HTTP server còn sống, không xác nhận DB ghi được.
        self.reply(200 if self.path == "/health" else 404,
                   {"status": "alive"} if self.path == "/health" else {"error": "not_found"})

    def do_POST(self):
        # Bước 1: đếm POST và kiểm đường dẫn/header/kích thước trước khi đọc body.
        with self.server.counter_lock:
            self.server.posts_seen += 1
        raw, error, status = b"", None, 200
        if self.path != "/webhook":
            status, error = 404, "not_found"
        elif self.headers.get("Transfer-Encoding"):
            status, error = 400, "transfer_encoding_not_supported"
        elif len(self.headers.get_all("Content-Length", [])) != 1:
            status, error = 411, "one_content_length_required"
        else:
            length = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[0-9]{1,10}", length):
                status, error = 400, "invalid_content_length"
            elif int(length) > self.server.max_body:
                status, error = 413, "body_too_large"
            elif self.headers.get_content_type() != "application/json":
                status, error = 415, "application_json_required"
            else:
                try:
                    raw = self.rfile.read(int(length))
                    if len(raw) != int(length):
                        status, error = 400, "incomplete_body"
                except OSError:
                    status, error = 408, "body_read_timeout"
        normalized, correlation = None, None
        if not error:
            # Bước 2: JSON/UTF-8 sai -> 400; JSON đọc được nhưng schema sai -> 422.
            try:
                payload = strict_json(raw.decode("utf-8"))
            except (InvalidPayload, UnicodeError):
                status, error = 400, "invalid_json"
            else:
                try:
                    normalized, correlation = validate(payload)
                except InvalidPayload as exc:
                    status, error = 422, str(exc)
        try:
            # Bước 3: ghi evidence và quyết định unique/duplicate trước khi ACK.
            result = self.server.ledger.record(raw, status, error, normalized, correlation)
        except (sqlite3.Error, OSError):
            # Không ghi bền được thì trả 503, không báo accepted. Log chỉ chứa
            # chẩn đoán cố định và UTC vì raw error có thể chứa dữ liệu nhạy cảm.
            with self.server.counter_lock:
                self.server.storage_errors += 1
            print(compact({"received_utc": utc_now(), "error": "storage_unavailable", "http_status": 503}), flush=True)
            self.reply(503, {"error": "storage_unavailable"})
            return
        self.reply(status, {"error": error, "request_id": result["request_id"]} if error else result)


def main():
    # Mặc định chỉ nghe localhost; không tự mở firewall hoặc kết nối Splunk.
    # evidence-kind là nhãn người chạy cung cấp, không phải chứng minh nguồn log.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, required=True, help="Private/ignored SQLite evidence file")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--evidence-kind", choices=("synthetic", "lab"), default="synthetic")
    parser.add_argument("--max-body", type=int, default=1048576)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", args.run_id):
        parser.error("run-id must be 1-80 ASCII letters/digits/underscore/dot/dash")
    if not 1 <= args.max_body <= 10485760:
        parser.error("max-body must be between 1 and 10485760 bytes")
    ledger = Ledger(args.db, args.run_id, args.evidence_kind)
    server = EchoServer((args.bind, args.port), ledger, args.max_body)
    print(compact({"status": "listening", "bind": args.bind, "port": server.server_port,
                   "run_id": args.run_id, "evidence_kind": args.evidence_kind}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        # Dừng bằng Ctrl+C rồi đối chiếu thống kê DB với counter của tiến trình.
        # Không xóa ledger khi dừng; lần chạy sau cần dùng lại để kiểm restart.
        server.server_close()
        print(compact({"ledger": ledger.summary(), "process_posts_seen": server.posts_seen,
                       "process_storage_errors": server.storage_errors}), flush=True)


if __name__ == "__main__":
    main()
