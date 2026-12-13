# Installation guide

## Requirements
* Python **3.10 or newer** (developed and tested on Python 3.14.3, Windows 11)
* About 600 MB of disk for packages, plus about 60 MB for the generated data, database and models
* No internet access is needed after the packages are installed; no API keys are needed

## Steps

```bash
cd Sentinellog
python -m venv .venv
# Windows (PowerShell):   .venv\Scripts\Activate.ps1
# Windows (cmd):          .venv\Scripts\activate.bat
# macOS / Linux:          source .venv/bin/activate
pip install -r requirements.txt
python -c "import sklearn, streamlit, pandas; print('ok', sklearn.__version__)"
```

> **OneDrive tip:** if the project lives inside a OneDrive folder, create the virtual environment *outside* it
> (for example `python -m venv %USERPROFILE%\.venvs\sentinellog`) so that OneDrive does not sync about 500 MB of
> packages. The development environment for this build is `C:\Users\<you>\.venvs\sentinellog`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Program 'pip.exe' failed to run: An Application Control policy has blocked this file` | Smart App Control blocks the `pip.exe` / `streamlit.exe` launcher stubs. Call the modules through Python instead: `python -m pip install -r requirements.txt` and `python -m streamlit run app.py`. |
| `ImportError: DLL load failed while importing _isfinite: An Application Control policy has blocked this file` | Windows Smart App Control / WDAC blocked a freshly released scikit-learn binary. Use the pinned `scikit-learn==1.9.1` from `requirements.txt` (`pip install scikit-learn==1.9.1`). |
| `UnicodeEncodeError: 'charmap' codec…` in old consoles | Fixed: the CLIs switch stdout to UTF-8. If you still see it, run `set PYTHONUTF8=1`. |
| Dashboard shows "first-time setup" | Expected when there is no database yet. It runs generate → train → score once, in about 30–60 s. |
| `no active model` | Run `python -m src.train_model`, then `python -m src.run_pipeline`. |
| Port 8501 in use | `streamlit run app.py --server.port 8502` |
