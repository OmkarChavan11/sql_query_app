from fastapi import FastAPI, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
import psycopg
import pandas as pd
import io
import base64
import httpx
import os
import re
import logging
from typing import Optional
from dotenv import load_dotenv

load_dotenv()  # Load environment variables from .env file

# Configure logging
logging.basicConfig(
    filename='sql_queries.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = FastAPI()
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

# Security Configuration
ALLOWED_SCHEMAS = ['public']  # Configure based on your needs
MAX_RESULT_ROWS = 10000  # Maximum rows to return
QUERY_TIMEOUT = 30000  # 30 seconds in milliseconds

# # Authentication dependency
# async def verify_auth(request: Request) -> dict:
#     """
#     Verify user is authenticated by checking the external auth API
#     Returns user info if authenticated, raises HTTPException otherwise
#     """
#     try:
#         # Get cookies from the incoming request
#         cookies = request.cookies
        
#         # Call the auth API with the user's cookies
#         async with httpx.AsyncClient() as client:
#             response = await client.post(
#                 'https://inrbonds.com/api/user/auth/login',
#                 json={'username': '', 'password': ''},
#                 cookies=cookies,
#                 timeout=5.0
#             )
            
#             data = response.json()
            
#             # Check if user is authenticated
#             if data and data.get('user'):
#                 return {
#                     'user': data.get('user'),
#                     'ip': request.client.host
#                 }
#             else:
#                 logger.warning(f"Unauthorized access attempt from {request.client.host}")
#                 raise HTTPException(
#                     status_code=401,
#                     detail="Unauthorized: Please login to inrbonds.com"
#                 )
                
#     except httpx.TimeoutException:
#         logger.error("Authentication service timeout")
#         raise HTTPException(
#             status_code=503,
#             detail="Authentication service timeout"
#         )
#     except HTTPException:
#         raise
#     except Exception as e:
#         logger.error(f"Authentication error: {str(e)}")
#         raise HTTPException(
#             status_code=401,
#             detail=f"Authentication failed: {str(e)}"
#         )

async def verify_auth(request: Request) -> dict:
    """
    Verify user is authenticated by checking the external auth API
    Returns user info if authenticated, raises HTTPException otherwise
    """
    try:
        # Get all cookies from the incoming request
        cookies = dict(request.cookies)
        
        logger.info(f"Forwarding cookies: {list(cookies.keys())}")
        
        # Call the auth API with the user's cookies
        async with httpx.AsyncClient() as client:
            response = await client.post(
                'https://inrbonds.com/api/user/auth/login',
                json={'username': '', 'password': ''},
                cookies=cookies,
                timeout=5.0,
                follow_redirects=True  # Follow redirects if any
            )
            
            # Check status code first
            if response.status_code != 200:
                logger.warning(f"Auth API returned status {response.status_code}")
                raise HTTPException(
                    status_code=401,
                    detail="Authentication failed: Invalid credentials"
                )
            
            # Try to parse JSON
            try:
                data = response.json()
            except:
                logger.error(f"Non-JSON response: {response.text[:500]}")
                raise HTTPException(
                    status_code=401,
                    detail="Authentication service error"
                )
            
            # Check if user is authenticated
            if data and data.get('user'):
                logger.info(f"Authenticated user: {data.get('user', {}).get('id')}")
                return {
                    'user': data.get('user'),
                    'ip': request.client.host
                }
            else:
                raise HTTPException(
                    status_code=401,
                    detail="Unauthorized: Please login to inrbonds.com"
                )
                
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Authentication error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable"
        )

@app.get("/test-auth")
async def test_auth(request: Request):
    """Test endpoint to debug authentication"""
    try:
        cookies = dict(request.cookies)
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                'https://inrbonds.com/api/user/auth/login',
                json={'username': '', 'password': ''},
                cookies=cookies,
                timeout=5.0
            )
            
            return {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "text": response.text[:500],
                "cookies_sent": list(cookies.keys())
            }
    except Exception as e:
        return {"error": str(e)}
    

def validate_sql_query(sql_query: str) -> tuple[bool, Optional[str]]:
    """
    Validate SQL query for security issues
    Returns (is_valid, error_message)
    """
    query_lower = sql_query.strip().lower()
    
    # 1. Must start with SELECT
    if not query_lower.startswith("select"):
        return False, "❌ Only SELECT queries are allowed"
    
    # 2. Block dangerous keywords
    dangerous_keywords = [
        'drop', 'delete', 'insert', 'update', 'alter', 
        'create', 'truncate', 'grant', 'revoke', 'execute',
        'exec', 'declare', 'cursor', 'procedure', 'function'
    ]
    
    for keyword in dangerous_keywords:
        if f' {keyword} ' in f' {query_lower} ' or query_lower.endswith(keyword):
            return False, f"❌ Keyword '{keyword}' is not allowed"
    
    # 3. Block system/metadata access
    blocked_patterns = [
        'version()',
        'pg_version',
        'current_database',
        'current_schema',
        'current_user',
        'session_user',
        r'\buser\b',
        'pg_',  # Block all pg_ system functions/tables
        'information_schema',
        'pg_catalog',
        'pg_database',
        'pg_tables',
        'pg_namespace',
        'pg_class',
        'pg_attribute',
        'pg_stat',
        'pg_settings',
        'pg_roles',
        'pg_user',
        'pg_shadow',
        'inet_server_addr',
        'inet_server_port',
        'server_version',
        'system_',
        'pg_sleep',
        'pg_read_file',
        'copy',
        'lo_import',
        'lo_export',
    ]
    
    for pattern in blocked_patterns:
        if pattern in query_lower:
            return False, "❌ Access to system information is restricted"
    
    # 4. Validate schema access (only allow whitelisted schemas)
    schema_pattern = r'\b(\w+)\.\w+'
    schema_matches = re.findall(schema_pattern, query_lower)
    
    for schema in schema_matches:
        if schema not in [s.lower() for s in ALLOWED_SCHEMAS]:
            return False, f"❌ Access to schema '{schema}' is not allowed"
    
    # 5. Block multiple statements (prevent SQL injection chains)
    if ';' in sql_query.rstrip().rstrip(';'):
        return False, "❌ Multiple statements are not allowed"
    
    # 6. Block comments that might hide malicious code
    if '--' in sql_query or '/*' in sql_query or '*/' in sql_query:
        return False, "❌ SQL comments are not allowed"
    
    return True, None


@app.get("/", response_class=HTMLResponse)
def form_page(request: Request):
    """
    Render the main query form page
    """
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "error": None, "sql_query": "", "csv_data": None}
    )


@app.post("/run", response_class=HTMLResponse)
async def run_query(
    request: Request,
    sql_query: str = Form(...),
    auth_info: dict = Depends(verify_auth)
):
    """
    Execute SQL query - REQUIRES AUTHENTICATION
    All queries are logged and validated before execution
    """
    conn = None
    
    try:
        # Log query attempt
        user_info = auth_info.get('user', {})
        user_id = user_info.get('id', 'unknown') if isinstance(user_info, dict) else 'unknown'
        client_ip = auth_info.get('ip', 'unknown')
        
        logger.info(f"Query attempt | User: {user_id} | IP: {client_ip} | Query: {sql_query[:200]}")
        
        # Validate query
        is_valid, error_msg = validate_sql_query(sql_query)
        if not is_valid:
            logger.warning(f"Blocked query | User: {user_id} | Reason: {error_msg} | Query: {sql_query[:200]}")
            return templates.TemplateResponse(
                "index.html",
                {
                    "request": request,
                    "error": error_msg,
                    "sql_query": sql_query,
                    "csv_data": None,
                },
            )
        
        # Create read-only connection with timeout
        conn = psycopg.connect(
            host=os.getenv('PGHOST'),
            port=os.getenv('PGPORT', '5432'),
            dbname=os.getenv('PGDATABASE'),
            user=os.getenv('PGUSER'),
            password=os.getenv('PGPASSWORD'),
            options=f"-c default_transaction_read_only=on -c statement_timeout={QUERY_TIMEOUT}"
        )
                
        # Execute query
        df = pd.read_sql_query(sql_query, conn)
        
        # # Check result size
        # if len(df) > MAX_RESULT_ROWS:
        #     logger.warning(f"Result too large | User: {user_id} | Rows: {len(df)}")
        #     return templates.TemplateResponse(
        #         "index.html",
        #         {
        #             "request": request,
        #             "error": f"❌ Query returned too many rows ({len(df):,}). Maximum allowed: {MAX_RESULT_ROWS:,}",
        #             "sql_query": sql_query,
        #             "csv_data": None,
        #         },
        #     )
        
        # Convert DataFrame to CSV
        buffer = io.StringIO()
        df.to_csv(buffer, index=False)
        csv_data = buffer.getvalue()
        buffer.close()
        
        # Encode as base64
        csv_base64 = base64.b64encode(csv_data.encode()).decode()
        
        logger.info(f"Query successful | User: {user_id} | Rows returned: {len(df)}")
        
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "error": None,
                "sql_query": sql_query,
                "csv_data": csv_base64,
            },
        )
    
    except HTTPException:
        # Re-raise authentication errors
        raise
    
    except psycopg.errors.QueryCanceled:
        logger.error(f"Query timeout | User: {user_id} | Query: {sql_query[:200]}")
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "error": f"⚠️ Query execution timeout (>{QUERY_TIMEOUT/1000}s). Please simplify your query.",
                "sql_query": sql_query,
                "csv_data": None,
            },
        )
    
    except Exception as e:
        logger.error(f"Query error | User: {user_id} | Error: {str(e)} | Query: {sql_query[:200]}")
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "error": f"⚠️ {str(e)}",
                "sql_query": sql_query,
                "csv_data": None,
            },
        )
    
    finally:
        # Always close connection
        if conn:
            conn.close()


@app.get("/health")
async def health_check():
    """
    Health check endpoint for monitoring
    """
    return {"status": "healthy", "service": "sql-runner"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)