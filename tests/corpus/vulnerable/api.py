from fastapi import Request

from service import execute


async def query_api(request: Request):
    data = await request.json()
    return await execute(data["sql"])
