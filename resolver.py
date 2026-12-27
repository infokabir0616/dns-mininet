

from __future__ import annotations

import argparse
import random
import socket
import struct
import sys

from dns_model import DNSMessage, DNSQuestion, DNSRecord

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16}
DNS_PORT = 53
MAX_ATTEMPTS = 3
IN = 1


class DNSError(RuntimeError):
    pass


def fqdn(name: str) -> str:
    return name.rstrip(".").lower() + "."


def encode_name(name: str) -> bytes:
    """Write a DNS name as length-prefixed labels, ending in a zero byte."""
    domain_text = name.rstrip('.')
    if not domain_text:
        return b"\x00"
    labels = domain_text.split('.')
    if len(labels) > 127:
        raise DNSError("too many labels")
    wire_name = bytearray()
    for label_text in labels:
        try:
            label_bytes = label_text.encode('ascii')
        except UnicodeEncodeError as exc:
            raise DNSError("non-ASCII domain label") from exc
        if not 1 <= len(label_bytes) <= 63:
            raise DNSError("invalid label length")
        wire_name.append(len(label_bytes))
        wire_name.extend(label_bytes)
    wire_name.append(0)
    if len(wire_name) > 255:
        raise DNSError("domain name too long")
    return bytes(wire_name)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Read a DNS name and return the position after its original encoding."""
    labels = []
    position = offset
    resume_at = None
    visited_offsets = set()
    while True:
        if position >= len(packet) or position < 0:
            raise DNSError("truncated DNS name")
        label_length = packet[position]
        if label_length & 0xC0 == 0xC0:
            if position + 1 >= len(packet):
                raise DNSError("truncated compression pointer")
            pointer_target = ((label_length & 0x3F) << 8) | packet[position + 1]
            if pointer_target >= len(packet) or pointer_target >= position or pointer_target in visited_offsets:
                raise DNSError("invalid or cyclic compression pointer")
            visited_offsets.add(pointer_target)
            if resume_at is None:
                resume_at = position + 2
            position = pointer_target
            continue
        if label_length & 0xC0:
            raise DNSError("invalid DNS label type")
        position += 1
        if label_length == 0:
            break
        if position + label_length > len(packet):
            raise DNSError("truncated DNS label")
        try:
            labels.append(packet[position:position + label_length].decode('ascii'))
        except UnicodeDecodeError as exc:
            raise DNSError("invalid label encoding") from exc
        position += label_length
        if len(labels) > 127:
            raise DNSError("too many DNS labels")
    return ('.'.join(labels) + '.' if labels else '.',
            resume_at if resume_at is not None else position)


def make_query(msg: DNSMessage) -> bytes:
    """Build a DNS query packet without requesting recursive resolution."""
    if not msg.questions:
        raise DNSError("DNS query has no questions")
    header = struct.pack('!6H', msg.ident, msg.flags & ~0x0100,
                         len(msg.questions), 0, 0, 0)
    question_data = bytearray()
    for question in msg.questions:
        question_data.extend(encode_name(question.name))
        question_data.extend(struct.pack('!HH', question.type, question.cls))
    return header + bytes(question_data)


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send a UDP request, ignoring replies with the wrong source or ID."""
    wire_query = make_query(msg)
    for _attempt in range(MAX_ATTEMPTS):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
                udp_socket.settimeout(timeout)
                udp_socket.sendto(wire_query, (server, DNS_PORT))
                while True:
                    reply, sender = udp_socket.recvfrom(4096)
                    if sender[0] != server or len(reply) < 2:
                        continue
                    reply_id = struct.unpack_from('!H', reply)[0]
                    if reply_id == msg.ident:
                        return reply
        except (socket.timeout, TimeoutError):
            continue
        except OSError as exc:
            raise DNSError(f"unable to query {server}: {exc}") from exc
    raise DNSError(f"No DNS response from {server} after {MAX_ATTEMPTS} attempts")


def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    request_id = random.randrange(65536) if ident == -1 else ident
    question = DNSQuestion(fqdn(name), qtype)
    message = DNSMessage(request_id, 0, [question])
    reply = parse_response(query_server(message, timeout, server), request_id)
    if reply.ident != request_id:
        raise DNSError("unexpected DNS response ID")
    return reply


def parse_response(packet: bytes, expected_id: int) -> DNSMessage:
    """Parse the header, question, and three resource-record sections."""
    if len(packet) < 12:
        raise DNSError("DNS packet shorter than header")
    transaction, flags, questions_count, answers_count, nameserver_count, extra_count = struct.unpack_from('!6H', packet)
    if transaction != expected_id:
        raise DNSError("unexpected DNS response ID")
    if not flags & 0x8000:
        raise DNSError("received a DNS query rather than a reply")
    position = 12
    questions = []
    for _ in range(questions_count):
        owner, position = decode_name(packet, position)
        if position + 4 > len(packet):
            raise DNSError("truncated question fields")
        record_type, record_class = struct.unpack_from('!HH', packet, position)
        position += 4
        questions.append(DNSQuestion(owner, record_type, record_class))

    def read_records(count: int) -> list[DNSRecord]:
        nonlocal position
        records = []
        for _ in range(count):
            owner, position = decode_name(packet, position)
            if position + 10 > len(packet):
                raise DNSError("truncated resource-record fields")
            kind, rclass, lifetime, data_size = struct.unpack_from('!HHIH', packet, position)
            position += 10
            end = position + data_size
            if end > len(packet):
                raise DNSError("truncated resource-record data")
            raw_data = packet[position:end]
            if kind == 1 and data_size == 4:
                value = socket.inet_ntoa(raw_data)
            elif kind in (2, 5):
                value, _ = decode_name(packet, position)
            elif kind == 15:
                if data_size < 3:
                    raise DNSError("invalid MX record")
                priority = struct.unpack_from('!H', packet, position)[0]
                hostname, _ = decode_name(packet, position + 2)
                value = (priority, hostname)
            elif kind == 16:
                texts = []
                cursor = position
                while cursor < end:
                    size = packet[cursor]
                    cursor += 1
                    if cursor + size > end:
                        raise DNSError("truncated TXT segment")
                    texts.append(packet[cursor:cursor + size].decode('utf-8', errors='replace'))
                    cursor += size
                value = ''.join(texts)
            else:
                value = raw_data
            records.append(DNSRecord(owner, kind, value, rclass, lifetime))
            position = end
        return records

    answers = read_records(answers_count)
    authority = read_records(nameserver_count)
    additional = read_records(extra_count)
    return DNSMessage(transaction, flags, questions, answers, authority, additional)


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """Follow NS referrals, using glue A records to reach the next server."""
    target_name = fqdn(name)
    server_queue = [root]
    queried_servers = set()
    for _ in range(24):
        if not server_queue:
            raise DNSError('resolution failed: no reachable nameserver with usable glue')
        server_ip = server_queue.pop(0)
        if server_ip in queried_servers:
            continue
        queried_servers.add(server_ip)
        if trace:
            from dns_model import TYPE_NAME
            print(f"TRACE query server={server_ip} name={target_name} type={TYPE_NAME.get(qtype, qtype)}")
        try:
            dns_reply = query(server_ip, target_name, qtype, timeout)
        except DNSError as exc:
            if trace:
                print(f"TRACE server unavailable {server_ip}: {exc}")
            continue
        if dns_reply.rcode == 3:
            raise DNSError(f"NXDOMAIN: {target_name} does not exist")
        if dns_reply.rcode != 0:
            if trace:
                print(f"TRACE server {server_ip} returned RCODE {dns_reply.rcode}")
            continue
        if dns_reply.answers:
            return dns_reply.answers
        if dns_reply.flags & 0x0400:
            return []
        delegated_names = [
            record.value.lower()
            for record in dns_reply.authority
            if record.type == QTYPE['NS'] and isinstance(record.value, str)
        ]
        if not delegated_names:
            if server_queue:
                continue
            return []
        glue_addresses = [
            record.value
            for record in dns_reply.additional
            if record.type == QTYPE['A']
            and isinstance(record.value, str)
            and record.name.lower() in delegated_names
        ]
        if not glue_addresses:
            print(f"WARNING: missing glue address for {', '.join(delegated_names)}", file=sys.stderr)
            if not server_queue:
                raise DNSError('referral has no in-message IPv4 glue')
            continue
        untried_servers = [
            address for address in glue_addresses
            if address not in queried_servers and address not in server_queue
        ]
        if trace:
            print(f"TRACE referral to {', '.join(glue_addresses)}")
        server_queue = untried_servers + server_queue
    raise DNSError('resolution stopped: too many referrals or referral loop')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("type", choices=QTYPE)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--server", metavar="ADDRESS",
                        help="send one query to this server")
    target.add_argument("--root", metavar="ADDRESS",
                        help="resolve iteratively, starting at this root server")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--trace", action="store_true",
                        help="print each resolution step (only with --root)")
    args = parser.parse_args()

    try:
        if args.server:
            response = query(args.server, args.name,
                             QTYPE[args.type], args.timeout)
            print(str(response))
        else:
            records = resolve_iteratively(
                args.name, QTYPE[args.type], args.root, args.timeout, args.trace)
            answer = DNSMessage(0, 0x8000, [DNSQuestion(fqdn(args.name), QTYPE[args.type])],
                                answers=records)
            print(str(answer))

    except DNSError as error:
        print(f"DNS error: {error}")
        return 1
    except socket.timeout:
        print("Query timed out")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
