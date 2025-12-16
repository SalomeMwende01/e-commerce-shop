from django.shortcuts import render, redirect, HttpResponse
from django.contrib.auth.models import User
from django.views.generic import View
from django.contrib import messages
from django.template.loader import render_to_string
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.utils.encoding import force_bytes, force_str, DjangoUnicodeDecodeError
from django.core.mail import EmailMessage
from django.conf import settings

from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.contrib.auth import authenticate, login, logout

from .utils import generate_token


# ---------------- SIGNUP ----------------
def signup(request):
    if request.method == "POST":
        email = request.POST['email']
        password = request.POST['pass1']
        confirm_password = request.POST['pass2']

        if password != confirm_password:
            messages.warning(request, "Password is Not Matching")
            return render(request, 'signup.html')

        if User.objects.filter(username=email).exists():
            messages.info(request, "Email is Taken")
            return render(request, 'signup.html')

        user = User.objects.create_user(email, email, password)
        user.is_active = True  # auto-active
        user.save()

        # Remove references to 'activate' route
        messages.success(request, "Signup successful! You can now login.")
        return redirect('/auth/login/')

    return render(request, "signup.html")



# ---------------- LOGIN ----------------
def handlelogin(request):
    if request.method == "POST":
        username = request.POST['email']
        userpassword = request.POST['pass1']

        myuser = authenticate(username=username, password=userpassword)

        if myuser:
            login(request, myuser)
            messages.success(request, "Login Success")
            return redirect('/')

        messages.error(request, "Invalid Credentials")
        return redirect('/auth/login/')

    return render(request, 'login.html')


# ---------------- LOGOUT ----------------
def handlelogout(request):
    logout(request)
    messages.info(request, "Logout Success")
    return redirect('/auth/login/')


# ---------------- REQUEST RESET EMAIL ----------------
class RequestResetEmailView(View):
    def get(self, request):
        return render(request, 'request-reset-email.html')

    def post(self, request):
        email = request.POST['email']
        user = User.objects.filter(email=email)

        if user.exists():
            message = render_to_string('reset-user-password.html', {
                'domain': '127.0.0.1:8000',
                'uid': urlsafe_base64_encode(force_bytes(user[0].pk)),
                'token': PasswordResetTokenGenerator().make_token(user[0]),
            })

            # Email sending commented out
            # email_message = EmailMessage('Reset Your Password', message, settings.EMAIL_HOST_USER, [email])
            # email_message.send()

            messages.info(request, f"Password reset link (for testing): {message}")

        return render(request, 'request-reset-email.html')


# ---------------- SET NEW PASSWORD ----------------
class SetNewPasswordView(View):
    def get(self, request, uidb64, token):
        context = {'uidb64': uidb64, 'token': token}

        try:
            user_id = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.get(pk=user_id)

            if not PasswordResetTokenGenerator().check_token(user, token):
                messages.warning(request, "Password Reset Link is Invalid")
                return render(request, 'request-reset-email.html')

        except DjangoUnicodeDecodeError:
            messages.error(request, "Invalid link")

        return render(request, 'set-new-password.html', context)

    def post(self, request, uidb64, token):
        context = {'uidb64': uidb64, 'token': token}

        password = request.POST['pass1']
        confirm_password = request.POST['pass2']

        if password != confirm_password:
            messages.warning(request, "Password is Not Matching")
            return render(request, 'set-new-password.html', context)

        try:
            user_id = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.get(pk=user_id)
            user.set_password(password)
            user.save()
            messages.success(request, "Password Reset Successful")
            return redirect('/auth/login/')

        except DjangoUnicodeDecodeError:
            messages.error(request, "Something went wrong")

        return render(request, 'set-new-password.html', context)
