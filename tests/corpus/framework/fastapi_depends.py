from fastapi import APIRouter, Depends
router = APIRouter()

@router.get('/private')
async def private(user=Depends(get_current_user)):
    return {'ok': True}
