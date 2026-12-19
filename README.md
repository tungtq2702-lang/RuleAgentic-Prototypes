# RuleAgentic -- Cybersecurity Automation Prototypes

Python prototypes developed during a one-month Software Engineering
internship at **CMC Cyber Security** (a member company of CMC
Corporation) in **October 2026**. The work was carried out as part of
the **RuleAgentic** project, which explores how vulnerability
information can be processed into Sigma detection rules and submitted
for human review.

This repository contains **three individual prototypes** related to
three stages of the broader project pipeline: CVE data enrichment, Sigma
rule validation, and GitLab Merge Request automation.

> **Scope note:** These files are prototypes developed as my internship
> work. They are not the complete RuleAgentic system. The AI-based
> detectability triage and Sigma rule generation stages were outside my
> individual implementation scope. The production components of the
> wider system were developed by the project team.

## At a glance

  -----------------------------------------------------------------------
  Prototype               Purpose                 Main technologies
  ----------------------- ----------------------- -----------------------
  CVE data enrichment     Collect vulnerability   Python, `asyncio`,
                          information from NVD,   `aiohttp`, REST APIs
                          FIRST EPSS and GitHub   
                          concurrently, then      
                          combine it into JSON    

  Sigma rule validation   Check extracted YAML,   Python, PyYAML,
                          validate its structure  `jsonschema`, pySigma
                          against a JSON Schema,  
                          and process it with     
                          pySigma                 

  GitLab Merge Request    Prepare a rule change   Python standard
  workflow                on a CVE-specific       library, GitLab REST
                          branch and create or    API
                          reuse a Merge Request   
  -----------------------------------------------------------------------

## 1. CVE data enrichment prototype

**File:** `CVE_Data_Enrichment_Prototype.py`

The prototype retrieves information about a CVE from three independent
sources:

-   **NVD:** vulnerability description and the presence of the
    `cisaExploitAdd` metadata field.
-   **FIRST EPSS:** the EPSS exploitation-probability score.
-   **GitHub repository search:** repository URLs and star counts for
    repositories matching the CVE identifier.

The requests are performed concurrently with `asyncio.gather()` and
`aiohttp`. The results are combined into one JSON object. The
implementation also includes a request timeout, HTTP error checking, and
optional GitHub authentication through the `GITHUB_TOKEN` environment
variable.

**Important limitations:** GitHub results are repository metadata only.
The prototype does not download or inspect repository contents, so a
search result is not proof that a repository contains a valid or
applicable proof of concept. The `cwe_ids` and `cvss` output fields are
placeholders in this version.

## 2. Sigma rule validation prototype

**Files:** - `demo_validator.py` - `sigma-detection-rule-schema.json` -
`validator_test_rule.yaml`

The validator explores a multi-step quality check for Sigma rules:

1.  Extract a YAML block from the input, including model-style fenced
    output.
2.  Parse the YAML with PyYAML.
3.  Validate the rule structure against the supplied JSON Schema.
4.  Process the rule with pySigma.
5.  Check the detection condition and collect diagnostics.
6.  Report an overall valid/invalid result, with field and line
    information where available.

The purpose is to catch formatting, parsing and structural problems
before a rule is submitted for review.

**Important limitation:** Passing these checks does not establish that a
rule detects the intended malicious behavior. Detection effectiveness
requires separate testing with representative security logs and attack
scenarios; that evaluation was outside the scope of this prototype.

## 3. GitLab Merge Request workflow prototype

**Files:** - `demo_merge_request.py` - `merge_request_test_rule.yaml`

This prototype uses the GitLab REST API to demonstrate a publishing and
review workflow. It:

-   validates and normalizes a CVE identifier;
-   creates or reuses a CVE-specific branch;
-   checks whether the target rule file already exists;
-   creates or updates the file and commits the change;
-   checks for an existing open Merge Request;
-   creates a Merge Request when one does not already exist.

The script supports command-line configuration, environment-variable
settings, request timeouts and a `--dry-run` mode. GitLab authentication
is read from `GITLAB_TOKEN`; the token should not be hard-coded or
committed to the repository.

**Important limitation:** The included rule file contains placeholder
content. This prototype demonstrates the GitLab publishing workflow; it
does not provide a deployable detection rule.

## Repository structure

``` text
RuleAgentic-Prototypes/
├── CVE_Data_Enrichment_Prototype.py
├── demo_validator.py
├── demo_merge_request.py
├── sigma-detection-rule-schema.json
├── validator_test_rule.yaml
├── merge_request_test_rule.yaml
└── README.md
```

## Getting started

The examples below assume Python is installed and commands are run from
the repository root.

### Install dependencies

``` bash
python -m pip install aiohttp PyYAML jsonschema pysigma
```

The GitLab workflow prototype uses Python's standard library and does
not require an additional third-party HTTP client.

### Run the prototypes

**CVE data enrichment**

``` bash
python CVE_Data_Enrichment_Prototype.py
```

To use authenticated GitHub API access, set `GITHUB_TOKEN` in your
environment before running the script. Authentication is optional.

**Sigma rule validation**

``` bash
python demo_validator.py
```

The script uses the included test rule and schema. Keep
`demo_validator.py`, `sigma-detection-rule-schema.json`, and
`validator_test_rule.yaml` together in the repository root so the
relative file paths resolve.

**GitLab Merge Request workflow --- dry run**

``` bash
python demo_merge_request.py --dry-run
```

The dry run prints the planned project, branch, rule-file destination
and target branch without making GitLab API changes.

To perform an actual publishing run, configure `GITLAB_TOKEN` and, if
needed, `GITLAB_URL`, `GITLAB_PROJECT_PATH`, `GITLAB_SOURCE_BRANCH` and
`GITLAB_TARGET_BRANCH` in the environment. Review the target project and
permissions before running without `--dry-run`.

## Technologies and concepts

-   **Python:** scripting, structured data processing and API
    integration.
-   **Asynchronous programming:** `asyncio`, `aiohttp` and concurrent
    requests.
-   **Vulnerability information:** CVE, NVD, EPSS and KEV-related
    metadata.
-   **Detection engineering:** Sigma rule structure, YAML, JSON Schema
    and pySigma.
-   **Software collaboration:** Git branches, commits and GitLab Merge
    Requests.
-   **Reliability considerations:** timeouts, HTTP errors, missing data,
    validation diagnostics and human review.

## Internship context and acknowledgement

These prototypes were developed during my October 2026 internship as a
Software Engineering Intern at CMC Cyber Security, a member company of
CMC Corporation, within the RuleAgentic project.

I am grateful to CMC Corporation and the CMC Cyber Security team for the
opportunity to learn from the project and contribute these prototypes.

For a fuller explanation of the internship context, implementation
decisions, challenges and learning outcomes, please refer to the
accompanying technical internship report.

------------------------------------------------------------------------

*This repository is presented as a technical showcase of my individual
internship work. Descriptions of the wider RuleAgentic pipeline provide
context and should not be interpreted as claims that I independently
implemented the complete system.*
