import argparse
import json
import psycopg
from psycopg.rows import dict_row

DSN = psycopg.connect(
    host = "localhost",
    dbname = "crisp",
    user = "postgres",
    password = "crisppassword"
)

def getAnalysisResult(assessmentID):
    with DSN.cursor(row_factory=dict_row) as cursor:
        # no assessment id = every assessment
        cursor.execute("""
            SELECT
                ar.AnalysisResultID AS "analysisID",
                ar.CorrelationID AS "correlationID",
                ar.VulnerabilityStatus AS "vulnerabilityStatus",
                ar.Confidence AS "confidence",
                ar.SupportingEvidence AS "supportingEvidence",
                ar.MissingInformation AS "missingInformation",
                ar.Recommendations AS "recommendations"
            FROM AnalystResult ar
            JOIN Correlation c ON c.CorrelationID = ar.CorrelationID
            WHERE %s::int IS NULL OR c.AssessmentID = %s
            ORDER BY ar.AnalysisResultID DESC;
        """, (assessmentID, assessmentID))

        rows = cursor.fetchall()
    return rows

def getAssetID(correlationID):
    with DSN.cursor(row_factory=dict_row) as cursor:
            cursor.execute("""
                SELECT
                    AssetID AS "assetID"
                FROM Correlation WHERE CorrelationID = %s;
            """, (correlationID, ))
    
            row = cursor.fetchone()
    return row["assetID"]

def getVulnerabilityID(correlationID):
    with DSN.cursor(row_factory=dict_row) as cursor:
            cursor.execute("""
                SELECT
                    VulnerabilityID AS "vulnerabilityID"
                FROM Correlation WHERE CorrelationID = %s;
            """, (correlationID, ))
    
            row = cursor.fetchone()
    return row["vulnerabilityID"]

def getAssetInfo(assetID):
    with DSN.cursor() as cursor:
    
            cursor.execute("""
                SELECT
                    AssetTypeID,
                    AssetName,
                    Vendor,
                    Product,
                    Version,
                    Build,
                    Hostname,
                    Description,
                    PublicFacing,
                    Status
                FROM InventoryAsset
                WHERE assetID = %s;
            """, (assetID,))
    
            row = cursor.fetchone()
    
    return row

def getVulnerabilityInfo(VulnerabilityID):
    with DSN.cursor() as cursor:
    
            cursor.execute("""
                SELECT *
                FROM Vulnerability
                WHERE VulnerabilityID = %s;
            """, (VulnerabilityID,))
    
            row = cursor.fetchone()
    
    return row     


def getAffectedVersions(vulnerabilityID):
    with DSN.cursor(row_factory=dict_row) as cursor:

            cursor.execute("""
                SELECT
                    VersionStart AS "start",
                    VersionEnd AS "end"
                FROM VulnerabilityAffectedVersion
                WHERE VulnerabilityID = %s;
            """, (vulnerabilityID,))
    
            row = cursor.fetchone()
    
    if row is None:
        return None, None
    return row["start"], row["end"]

def qaCheck(analysis, asset, vulnerability, affectedVersionStart, affectedVersionEnd):

    if analysis["vulnerabilityStatus"] == "unknown":
        return "Further Review"

    if asset is None or vulnerability is None:
        return "Further Review"

    if analysis["confidence"] == "LOW":
        return "Further Review"

    if not analysis["supportingEvidence"]:
        return "Rejected"

    if analysis["vulnerabilityStatus"] == "vulnerable":
        return "Verified"

    if analysis["vulnerabilityStatus"] == "not_vulnerable":
        return "Verified"

    return "Further Review"

def getPriorityScore(vulnerabilityID):
    with DSN.cursor() as cursor:
            cursor.execute("""
                SELECT
                    CVSSScore
                FROM Vulnerability
                WHERE VulnerabilityID = %s;
            """, (vulnerabilityID,))
            row = cursor.fetchone()
    
    # Priority cannot be NULL in the Finding table
    if row is None or row[0] is None:
        return 0
    return row[0]

def findingExists(organizationID, assetID, vulnerabilityID):
    with DSN.cursor() as cursor:
        cursor.execute("""
            UPDATE Finding
            SET LastVerified = CURRENT_TIMESTAMP
            WHERE OrganizationID = %s
              AND AssetID = %s
              AND VulnerabilityID = %s;
        """, (
            organizationID,
            assetID,
            vulnerabilityID
        ))
        found = cursor.rowcount > 0

    DSN.commit()
    return found

def saveFurtherReview(analysisResultID, reason):
    with DSN.cursor() as cursor:
        cursor.execute("""
            INSERT INTO QAFurtherReview
                (AnalysisResultID, Reason)
            VALUES (%s, %s)

            ON CONFLICT (AnalysisResultID)
            DO UPDATE SET
                Reason = EXCLUDED.Reason;
        """, (
            analysisResultID,
            reason
        ))

    DSN.commit()

def saveVerifiedFinding(organizationID, assetID, vulnerabilityID, priority):

    with DSN.cursor() as cursor:
        cursor.execute("""
            INSERT INTO Finding
            (
                OrganizationID,
                AssetID,
                VulnerabilityID,
                Priority,
                FindingStatus,
                FirstDetected,
                LastVerified
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                'Open',
                CURRENT_TIMESTAMP,
                CURRENT_TIMESTAMP
            );
        """, (
            organizationID,
            assetID,
            vulnerabilityID,
            priority
        ))

    DSN.commit()

parser = argparse.ArgumentParser(description="Check the analyzer results and save the verified findings.")
parser.add_argument("--assessment", type=int, help="only check results from this assessment id")
args = parser.parse_args()

analysisResult = getAnalysisResult(args.assessment)
organizationID = 1
for analysis in analysisResult:
    correlationID = analysis["correlationID"]
    assetID = getAssetID(correlationID)
    asset = getAssetInfo(assetID)
    vulnerabilityID = getVulnerabilityID(correlationID)
    vulnerability = getVulnerabilityInfo(vulnerabilityID)
    affectedVersionStart, affectedVersionEnd = getAffectedVersions(vulnerabilityID)

    verdict = qaCheck(analysis, asset, vulnerability, affectedVersionStart, affectedVersionEnd)
    print("asset: ", assetID, "\n   verdict: ", verdict)

    if verdict == "Further Review":
        reason = analysis["supportingEvidence"]
        analysisID = analysis["analysisID"]
        #saveFurtherReview(analysisID, reason)
    elif verdict == "Verified" and analysis["vulnerabilityStatus"] == "vulnerable":
         # a verified not_vulnerable result is not a finding
         if not findingExists(organizationID, assetID, vulnerabilityID):
             priority = getPriorityScore(vulnerabilityID)
             saveVerifiedFinding(organizationID, assetID, vulnerabilityID, priority)

DSN.close()
