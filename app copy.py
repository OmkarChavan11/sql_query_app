from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import psycopg
import io, csv, base64

app = FastAPI()
templates = Jinja2Templates(directory="templates")

@app.get("/", response_class=HTMLResponse)
def form_page(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "results": None, "error": None})

@app.post("/run", response_class=HTMLResponse)
def run_query(request: Request, sql_query: str = Form(...)):
    try:
        if not sql_query.strip().lower().startswith("select"):
            return templates.TemplateResponse(
                "index.html",
                {"request": request, "results": None, "error": "❌ Only SELECT queries are allowed", "sql_query": sql_query}
            )

        # Create a new connection just for this request
        conn = psycopg.connect("dbname=Inrbonds user=itops password=Inr@1234 host=inrbonds-prod.c1y3qypq7fsx.ap-south-1.rds.amazonaws.com port=5432 sslmode=require",
            options="-c default_transaction_read_only=on")
        with conn.cursor() as cur:
            cur.execute(sql_query)
            rows = cur.fetchall()
            columns = [desc[0] for desc in cur.description]

        # ✅ Convert to CSV (in memory)
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(columns)
        writer.writerows(rows)
        csv_data = buffer.getvalue()
        buffer.close()

        # ✅ Encode as base64 so we can pass safely to template
        csv_base64 = base64.b64encode(csv_data.encode()).decode()

        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "results": {"columns": columns, "rows": rows},
                "error": None,
                "sql_query": sql_query,
                "csv_data": csv_base64,   # 👈 pass CSV
            }
        )

    except Exception as e:
        return templates.TemplateResponse(
            "index.html",
            {"request": request, "results": None, "error": f"⚠️ {str(e)}", "sql_query": sql_query}
        )
