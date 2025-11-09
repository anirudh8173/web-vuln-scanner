# test_vuln.py
from flask import Flask, request, render_template_string
app = Flask(__name__)

@app.route('/')
def index():
    q = request.args.get('q', '')
    return render_template_string("""
    <h1>Test Vulnerable Site</h1>
    <p>Search echo: {{ q }}</p>
    <a href="/search?q=hello">search link</a>
    <form action="/submit" method="post">
      <input name="name" />
      <input type="submit" />
    </form>
    """, q=q)

@app.route('/submit', methods=['POST'])
def submit():
    name = request.form.get('name', '')
    # intentionally reflect input (vulnerable)
    return f"You posted: {name}"

if __name__ == '__main__':
    app.run(port=9000)
