from __future__ import annotations

from imapledger.config import ImapSettings, Settings
from imapledger.mail_service import MailService
from imapledger.mailbox import MailboxItem, MessageSort
from imapledger.message import MailSummary, parse_message


def test_mail_service_lists_pages_and_opens_messages_read_only(monkeypatch) -> None:
    summary = MailSummary(7, "sender", "subject", "date", "id", 123, frozenset())
    message = parse_message(7, b"From: sender@example.org\r\nSubject: hello\r\n\r\nbody", max_body_chars=100)

    class FakeBrowserMailbox:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.uidvalidity = 42
            self.message_count = 2

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def fetch_summary_page(self, *, offset, limit, sort):
            assert (offset, limit, sort) == (0, 1, MessageSort.NEWEST)
            return (summary,)

        def fetch_uid(self, uid):
            return MailboxItem(uid, message=message)

    monkeypatch.setattr("imapledger.mail_service.BrowserMailbox", FakeBrowserMailbox)
    service = MailService(
        Settings(imap=ImapSettings(host="imap.example.org", username="user@example.org")),
        "secret",
    )

    page = service.list_messages("INBOX", limit=1)
    detail = service.get_message("INBOX", 7)

    assert page.folder == "INBOX"
    assert page.total == 2
    assert page.items == (summary,)
    assert page.has_next
    assert detail.item.message == message
    assert not hasattr(detail, "persisted_state")



def test_server_search_returns_summary_pages_without_fetching_message_bodies() -> None:
    class SearchClient:
        use_uid = True

        def __init__(self) -> None:
            self.searches = []
            self.fetches = []

        def login(self, _username, _password) -> None:
            pass

        def select_folder(self, _folder, readonly=False):
            assert readonly
            return {b"UIDVALIDITY": 42, b"EXISTS": 3}

        def search(self, criteria, charset=None):
            self.searches.append(criteria)
            return [10, 20, 30]

        def fetch(self, uids, data, modifiers=None):
            uids = tuple(uids)
            data = tuple(data)
            self.fetches.append((uids, data))
            assert "BODY.PEEK[]" not in data and "BODY[]" not in data
            header = (
                b"From: sender@example.org\r\n"
                b"Subject: Invoice\r\n"
                b"Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
                b"Message-ID: <invoice>\r\n\r\n"
            )
            return {
                uid: {
                    b"BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]": header,
                    b"FLAGS": (),
                    b"RFC822.SIZE": 100,
                }
                for uid in uids
            }

        def logout(self) -> None:
            pass

    client = SearchClient()
    service = MailService(
        Settings(imap=ImapSettings(host="imap.example.org", username="user@example.org")),
        "secret",
        client_factory=lambda *_args, **_kwargs: client,
    )

    page = service.search_messages("INBOX", "invoice", limit=1, offset=1)

    assert client.searches == [["TEXT", "invoice"]]
    assert client.fetches[0][0] == (20,)
    assert "BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]" in client.fetches[0][1]
    assert page.total == 3
    assert page.has_previous and page.has_next
    assert page.items[0].uid == 20
    assert page.items[0].subject == "Invoice"
