from django.urls import path

from . import views

app_name = "redact"

urlpatterns = [
    path("", views.index, name="index"),
    path("upload/", views.upload, name="upload"),
    path("preview/", views.preview, name="preview"),
    path("paste/", views.paste, name="paste"),
    path("scrub/", views.scrub_log, name="scrub"),
    path("delete/", views.delete_log, name="delete"),
    path("entries/", views.entries_view, name="entries"),
]
