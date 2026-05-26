# 📋 GitHub Setup Instructions — Cloud Security Portfolio

Follow these steps to publish your portfolio to GitHub.

---

## Step 1: Create Your GitHub Repository

1. Go to [github.com](https://github.com) and sign in
2. Click the **+** button → **New repository**
3. Repository name: `cloud-security-portfolio`
4. Description: `Mid-level cloud security portfolio covering AWS, Azure, and GCP | DoD 8140 aligned`
5. Set to **Public**
6. Do NOT initialize with README (you already have one)
7. Click **Create repository**

---

## Step 2: Upload Your Portfolio

### Option A — GitHub Desktop (Easiest)
1. Download [GitHub Desktop](https://desktop.github.com)
2. Click **File → Add Local Repository**
3. Select the `cloud-security-portfolio` folder
4. Click **Publish repository**

### Option B — Command Line
```bash
cd cloud-security-portfolio

# Initialize git
git init

# Add all files
git add .

# First commit
git commit -m "Initial commit: Cloud Security Portfolio — AWS, Azure, GCP"

# Connect to your GitHub repo (replace YOUR_USERNAME)
git remote add origin https://github.com/YOUR_USERNAME/cloud-security-portfolio.git

# Push to GitHub
git branch -M main
git push -u origin main
```

---

## Step 3: Enhance Your GitHub Profile

### Pin this repository
1. Go to your GitHub profile
2. Click **Customize your pins**
3. Select `cloud-security-portfolio`
4. Click **Save pins**

### Add a GitHub Profile README
1. Create a new repo named exactly: `YOUR_USERNAME` (same as your username)
2. Add a `README.md` — it shows up on your profile page
3. Include your name, skills, certifications in progress, and link to this portfolio

### Update repo settings
1. Go to your repo → **Settings**
2. Add topics: `cybersecurity`, `aws`, `azure`, `gcp`, `python`, `terraform`, `dod`, `cloud-security`
3. Add website: your LinkedIn URL

---

## Step 4: Keep It Active

GitHub shows contribution activity — recruiters look at this. Keep your portfolio green by:

- Committing updates weekly (even small improvements)
- Adding new projects as you learn
- Updating cert status as you earn them
- Writing blog-style writeups in the `docs/` folder

---

## Your Portfolio URL
After publishing: `https://github.com/YOUR_USERNAME/cloud-security-portfolio`

Add this URL to:
- ✅ LinkedIn profile (Featured section)
- ✅ Resume
- ✅ Job applications
- ✅ Email signature
