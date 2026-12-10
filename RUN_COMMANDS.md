# SecureCode AI - Run Commands (Step by Step)

Indha document-la **run panna commands mattum** step-by-step-aa irukku (Windows PowerShell).

---

## A) First Time Run (New PC / First Setup)

### Step 1: PowerShell open pannunga
- Windows key press pannunga
- `PowerShell` type pannunga
- Open pannunga

### Step 2: Project folder-ku pogunga
```powershell
cd "C:\path\to\securecode-ai"
```

**Example (unga current PC path):**
```powershell
cd "C:\Users\Rakesh\OneDrive\Documents\Default Project\securecode-ai"
```

### Step 3: Python irukka check pannunga
```powershell
python --version
```

> Python install illa na, Python install pannitu (Add to PATH tick pannitu) again indha step continue pannunga.

### Step 4: Virtual environment create pannunga (first time only)
```powershell
python -m venv venv
```

### Step 5: Required packages install pannunga (first time only)
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 6: App run pannunga
```powershell
.\venv\Scripts\python.exe app.py
```

### Step 7: Browser-la open pannunga
Browser address bar-la type pannunga:
```text
http://127.0.0.1:5000
```

### Step 8: App stop panna
PowerShell-la (app running window):
```text
Ctrl + C
```

---

## B) Next Time Run (Already setup aayiduchu na)

### Step 1: Project folder-ku pogunga
```powershell
cd "C:\path\to\securecode-ai"
```

### Step 2: App run pannunga
```powershell
.\venv\Scripts\python.exe app.py
```

### Step 3: Browser-la open pannunga
```text
http://127.0.0.1:5000
```

### Step 4: Stop panna
```text
Ctrl + C
```

---

## C) Important Notes (Short)
- First time `pip install` ku internet venum.
- App run aagumbodhu PowerShell window close panna koodadhu.
- Vera PC-la copy pannumbodhu `venv` folder copy panna vendam (new PC-la Step 4 & 5 again pannunga).
