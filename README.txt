ITT320 AWARENESS PORTAL - UPDATED PACKAGE

FILES
- app_itt320_complete_awareness.py : full Flask application source
- requirements.txt                 : Python dependencies

LOCAL RUN
1. Install Python 3.
2. Open a terminal in this folder.
3. Run: pip install -r requirements.txt
4. Run: python app_itt320_complete_awareness.py
5. Open: http://127.0.0.1:5001

RENDER SETTINGS
Build Command:
pip install -r requirements.txt

Start Command:
gunicorn app_itt320_complete_awareness:app --bind 0.0.0.0:$PORT

Set FLASK_SECRET_KEY as a strong secret environment variable in Render.

IMPORTANT NOTES
- The database is initialized when the app is imported by Gunicorn.
- SQLite data on a normal ephemeral Render filesystem may be lost after a
  redeploy/restart. Use a persistent disk or an external database if the
  project requires records to survive redeployments.
- Use only fictional participant details and genuine, consented classroom
  observations. Do not invent research findings or participant outcomes.
- The new Reconnaissance, Attack Materials, Observation Log and Blue Team
  pages are evidence-recording forms. They start empty by design.
- Do not publicly deploy or share course materials unless the lecturer has
  authorized that use under the assignment instructions.
