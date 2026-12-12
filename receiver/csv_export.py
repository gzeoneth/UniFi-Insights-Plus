"""CSV downloads shared by the event log and IP pairs."""

from collections import deque
import csv
import io

from fastapi.responses import StreamingResponse

from query_helpers import sanitize_csv_cell
from request_work import current_work, RequestGone


_CHUNK_CHARS = 256 * 1024


def _encode(columns, rows):
    work = current_work()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(columns)
    for row in rows:
        if work is not None and work.disconnected.is_set():
            raise RequestGone()
        # csv.writer handles numeric values and NULLs natively. Keep formula
        # neutralization on every text field, including resolved labels.
        writer.writerow([sanitize_csv_cell(v) if isinstance(v, str) else v for v in row])
        if output.tell() >= _CHUNK_CHARS:
            yield output.getvalue().encode('utf-8')
            output.seek(0)
            output.truncate()
    if output.tell():
        yield output.getvalue().encode('utf-8')


def csv_download(filename, columns, rows):
    """Read all rows before sending headers, retaining only encoded chunks.

    A query error must not produce a partial success. The caller can close
    its cursor and release the transaction before a slow client downloads
    the first byte. No event data is written to temporary files.
    """
    chunks = deque(_encode(columns, rows))

    async def drain():
        # The chunks are ready in memory. No worker dispatch per CSV line.
        while chunks:
            yield chunks.popleft()

    return StreamingResponse(drain(), media_type='text/csv',
                             headers={'Content-Disposition': f'attachment; filename={filename}'})
