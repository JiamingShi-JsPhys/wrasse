from fastapi import APIRouter, Depends
router = APIRouter()

@router.get('/x')
async def handler(request, user=Depends(get_current_user)):
    url = request.query_params['url']
    return await get(url)
