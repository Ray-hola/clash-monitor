"""Versioned transfer worker. Admission, counters and connection ownership stay in Gate."""
API = 1


async def transfer(read, forward):
    while True:
        chunk = await read(65536)
        if not await forward(chunk) or not chunk:
            return
