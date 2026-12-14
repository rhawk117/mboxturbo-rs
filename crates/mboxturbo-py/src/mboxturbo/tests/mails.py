"""Mail shared by the select tests: one rich, one plain and one damaged message, and
the table of every selector, so each is defined once."""

from mboxturbo import Attachment, Body, Header, Message, Security, Selector

SEPARATOR = 'From a@example.com Mon Jan  1 00:00:00 2024\n'
RICH = (
    f'{SEPARATOR}'
    'Return-Path: <a@example.com>\n'
    'Received: from relay.example.org (relay.example.org [192.0.2.7]) by mx.example.org; '
    'Mon, 01 Jan 2024 12:00:10 +1300\n'
    'Authentication-Results: mx.example.org; dmarc=pass header.from=example.com; '
    'spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; '
    'compauth=pass reason=100\n'
    'Received-SPF: pass (mx.example.org: domain of a@example.com designates 192.0.2.7 as '
    'permitted sender) receiver=mx.example.org; client-ip=192.0.2.7\n'
    'ARC-Seal: i=1; a=rsa-sha256; d=example.org; s=arc; cv=none; b=c2VhbA==\n'
    'ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=arc; '
    'h=from:subject; bh=aGFzaA==; b=c2ln\n'
    'ARC-Authentication-Results: i=1; mx.example.org; spf=pass '
    'smtp.mailfrom=example.com\n'
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel; '
    'h=from:to:subject; bh=aGFzaA==; b=c2ln\n'
    'X-Microsoft-Antispam: BCL:0;\n'
    'X-Forefront-Antispam-Report: CIP:192.0.2.7;CTRY:US;SFV:NSPM;SCL:1;SFS:(1);\n'
    'Message-ID: <rich-1@example.com>\n'
    'Date: Mon, 01 Jan 2024 12:00:00 +1300\n'
    'From: Alice <a@example.com>\n'
    'To: Bob <b@example.com>\n'
    'Cc: Carol <c@example.com>\n'
    'Reply-To: Dan <d@example.com>\n'
    'Subject: rich café\n'
    'X-Seen: Tue, 02 Jan 2024 00:00:00 +0100\n'
    'MIME-Version: 1.0\n'
    'Content-Type: multipart/mixed; boundary="M"\n'
    '\n'
    '--M\n'
    'Content-Type: multipart/alternative; boundary="A"\n'
    '\n'
    '--A\n'
    'Content-Type: text/plain\n'
    '\n'
    'plain text\n'
    '--A\n'
    'Content-Type: text/html\n'
    '\n'
    '<p>html text</p>\n'
    '--A--\n'
    '--M\n'
    'Content-Type: application/octet-stream; name="x.bin"\n'
    'Content-Disposition: attachment; filename="x.bin"\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AAEC\n'
    '--M\n'
    'Content-Type: image/png; name="logo.png"\n'
    'Content-Disposition: inline; filename="logo.png"\n'
    'Content-ID: <logo>\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AwQF\n'
    '--M--\n'
    '\n'
)
PLAIN = f'{SEPARATOR}From: a@example.com\nSubject: plain\n\nbody\n\n'
DAMAGED = (
    f'{SEPARATOR}'
    'Subject\n'
    'Date: not a date\n'
    'Content-Type: multipart/mixed; boundary="Z"\n'
    '\n'
    '--Z\n'
    'Content-Type: text/plain; charset=utf-8\n'
    '\n'
    'cut off\n\n'
)

SELECTORS: dict[str, Selector[object]] = {
    'position': Message().position(),
    'offset': Message().offset(),
    'size': Message().size(),
    'raw': Message().raw(),
    'from': Header('From').addresses(),
    'to': Header('To').addresses(),
    'cc': Header('Cc').addresses(),
    'reply_to': Header('Reply-To').addresses(),
    'subject': Header('Subject'),
    'date': Header('Date').date(),
    'date_offset_minutes': Header('Date').utc_offset(),
    'message_id': Header('Message-ID').message_id(),
    'received': Header('Received').all(),
    'authentication_results': Header('Authentication-Results').all(),
    'received_spf': Header('Received-SPF').all(),
    'dkim_signature': Header('DKIM-Signature').all(),
    'return_path': Header('Return-Path'),
    'text': Body().text(),
    'html': Body().html(),
    'body': Body(),
    'attachment_names': Attachment().names(),
    'attachment_types': Attachment().types(),
    'attachment_sizes': Attachment().sizes(),
    'attachment_sha256': Attachment().sha256(),
    'attachments': Attachment(),
    'inline_parts': Attachment().inline(),
    'inline_part_names': Attachment().inline().names(),
    'inline_part_types': Attachment().inline().types(),
    'inline_part_sizes': Attachment().inline().sizes(),
    'inline_part_sha256': Attachment().inline().sha256(),
    'auth_results': Security().auth_results(),
    'arc_sets': Security().arc_sets(),
    'dkim_signatures': Security().dkim_signatures(),
    'received_hops': Security().received_hops(),
    'received_spf_parsed': Security().received_spf(),
    'microsoft_antispam': Security().microsoft_antispam(),
    'verdict_dmarc': Security().dmarc(),
    'verdict_spf': Security().spf(),
    'verdict_dkim': Security().dkim(),
    'verdict_compauth': Security().compauth(),
}
