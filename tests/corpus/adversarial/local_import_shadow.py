import a as service
from fastapi import APIRouter, Depends
router = APIRouter()

@router.get('/y')
async def handler(request, user=Depends(get_current_user)):
    import b as service
    url = request.query_params['url']
    return service.get(url)
