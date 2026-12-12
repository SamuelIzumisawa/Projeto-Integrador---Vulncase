from .models import get_role

def role(request):
    if request.user.is_authenticated:
        return {"role": get_role(request.user)}
    return {}
