import os
import random
import pandas as pd

def generate_phishing_dataset(output_path="data/phishing_emails.csv", num_samples=1200):
    """
    Generates a realistic, balanced dataset of phishing and legitimate emails.
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    random.seed(42)

    phishing_templates = [
        # Account Suspensions & Verification
        {
            "subject": "URGENT: Your {bank} Account Has Been Suspended!",
            "body": "Dear customer, We detected unauthorized login attempts on your account. To unlock your access immediately, verify your credentials here: {phish_url}. Failure to verify within 24 hours will result in permanent account termination.",
            "sender": "security-alert@{domain_fake}"
        },
        {
            "subject": "Security Notification: Password Expiry Warning",
            "body": "Your office network password will expire today. Please click {phish_url} to keep your current password and prevent email service interruption.",
            "sender": "admin-support@{domain_fake}"
        },
        # Banking & Financial
        {
            "subject": "Immediate Action Required: Wire Transfer Confirmation",
            "body": "A payment of $4,850.00 USD was initiated from your account. If you did NOT authorize this transaction, cancel it immediately at {phish_url}.",
            "sender": "transfers@{bank_domain_fake}"
        },
        {
            "subject": "Invoice #{num} Payment Overdue - Final Notice",
            "body": "Your account is past due. Please review the attached invoice breakdown and process payment via our secure portal: {phish_url}.",
            "sender": "billing-dept@{domain_fake}"
        },
        # Crypto & Wallets
        {
            "subject": "Crypto Wallet Alert: KYC Verification Required",
            "body": "New regulatory guidelines require immediate identity re-verification. Re-sync your private keys at {phish_url} to unlock wallet withdrawals.",
            "sender": "no-reply@{crypto_fake}"
        },
        # Cloud Services & Shared Files
        {
            "subject": "Shared Document: Executive Salary Report 2026.pdf",
            "body": "CEO shared a confidential document with you via CloudDrive. Click here to view document: {phish_url}.",
            "sender": "docs-noreply@{cloud_fake}"
        },
        # Package Delivery
        {
            "subject": "Delivery Failed: Package #{num} Pending Clearance",
            "body": "We could not deliver your parcel due to incorrect address information. Pay $2.99 fee and confirm delivery details at {phish_url}.",
            "sender": "post-service@{delivery_fake}"
        },
        # HR & Payroll
        {
            "subject": "HR Notice: Update Direct Deposit Directives",
            "body": "Attention staff: payroll system upgrade requires everyone to log in at {phish_url} and re-submit tax forms before Friday.",
            "sender": "hr-payroll@{domain_fake}"
        }
    ]

    safe_templates = [
        # Team & Project Meetings
        {
            "subject": "Project Status Sync - Sprint Review Agenda",
            "body": "Hi team, attached is the agenda for our weekly sprint review. Please take a look at the slide deck here: {safe_url}. See you all at 2 PM.",
            "sender": "alex.smith@company.com"
        },
        {
            "subject": "Re: Code Review for Authentication Module",
            "body": "Thanks for submitting the PR! I left a few comments on line 45 regarding error handling. Check out the diff at {safe_url}.",
            "sender": "dev-lead@company.com"
        },
        # Legitimate Corporate Receipts & Orders
        {
            "subject": "Your Order Confirmation #{num}",
            "body": "Thank you for your purchase! We are processing your order. You can track your shipment status anytime at {safe_url}.",
            "sender": "orders@store.com"
        },
        {
            "subject": "Monthly Cloud Billing Statement - July 2026",
            "body": "Your automated billing invoice for account #{num} is ready. Total charged: $42.15. Access your account summary on {safe_url}.",
            "sender": "billing@cloudservice.com"
        },
        # General Corporate News & Updates
        {
            "subject": "Company Quarterly All-Hands Meeting Recording",
            "body": "Hello everyone, if you missed yesterday's all-hands meeting, the video recording and presentation slides are now available at {safe_url}.",
            "sender": "internal-comms@company.com"
        },
        {
            "subject": "Weekly Tech Newsletter: Innovations in AI",
            "body": "Here are this week's top stories in software engineering and cloud computing. Read full articles on our portal: {safe_url}.",
            "sender": "newsletter@techdigest.io"
        },
        # HR & Calendar Invitations
        {
            "subject": "Invitation: Quarterly Performance Check-in",
            "body": "Hi, let's schedule 30 minutes next Tuesday for our 1-on-1 performance sync. Calendar link: {safe_url}.",
            "sender": "manager@company.com"
        },
        # Personal & Social
        {
            "subject": "Dinner plans this weekend?",
            "body": "Hey! Hope you are having a great week. Are we still good for dinner this Saturday? Let me know what time works best for you.",
            "sender": "friend@gmail.com"
        }
    ]

    # Phishing URL & domain generators
    fake_domains = ["sec-verify-app.com", "login-portal-update.xyz", "account-alert-security.top", "verify-online-banking.click", "auth-check-update.info", "user-identity-check.work"]
    fake_banks = ["Chase-Bank", "PayPal-Security", "WellsFargo-Notice", "BankOfAmerica-Alert", "Citibank-Support"]
    fake_bank_domains = ["chase-online-verify.xyz", "paypal-resolution-center.top", "wellsfargo-secure-login.click"]
    fake_crypto = ["binance-verify-key.xyz", "coinbase-auth-update.top", "metamask-resync.info"]
    fake_cloud = ["drive-share-doc.top", "dropbox-verify-access.xyz", "onedrive-login-secure.click"]
    fake_delivery = ["dhl-parcel-tracking.xyz", "fedex-update-address.top", "usps-redelivery.info"]

    phish_url_patterns = [
        "http://192.168.1.105/login.php?user=verify",
        "http://10.0.0.42/bank/signin.html",
        "http://{domain}/verify-account-now/login?token={num}",
        "http://{domain}/signin?user=customer@account.com",
        "http://bit.ly/3x89{num}",
        "http://tinyurl.com/secure-login-pass",
        "http://user:password@{domain}/admin/login",
        "http://{domain}/auth/confirm_password.php"
    ]

    safe_url_patterns = [
        "https://docs.google.com/document/d/1A2b3C4d5E6f7G8h9I0j/edit",
        "https://github.com/company/repo/pull/{num}",
        "https://company.com/portal/dashboard",
        "https://company.slack.com/archives/C12345678",
        "https://www.store.com/orders/track?id={num}",
        "https://cloudservice.com/billing/invoices/2026-{num}",
        "https://calendar.google.com/calendar/event?eid={num}"
    ]

    records = []

    for i in range(num_samples):
        is_phishing = (i % 2 == 0)
        rand_num = random.randint(1000, 9999)

        if is_phishing:
            tmpl = random.choice(phishing_templates)
            domain = random.choice(fake_domains)
            bank = random.choice(fake_banks)
            bank_domain = random.choice(fake_bank_domains)
            crypto_fake = random.choice(fake_crypto)
            cloud_fake = random.choice(fake_cloud)
            delivery_fake = random.choice(fake_delivery)

            url_pattern = random.choice(phish_url_patterns)
            phish_url = url_pattern.format(domain=domain, num=rand_num)

            subject = tmpl["subject"].format(bank=bank, num=rand_num)
            body = tmpl["body"].format(
                bank=bank,
                phish_url=phish_url,
                num=rand_num
            )
            sender = tmpl["sender"].format(
                domain_fake=domain,
                bank_domain_fake=bank_domain,
                crypto_fake=crypto_fake,
                cloud_fake=cloud_fake,
                delivery_fake=delivery_fake
            )
            label = 1 # Phishing
        else:
            tmpl = random.choice(safe_templates)
            url_pattern = random.choice(safe_url_patterns)
            safe_url = url_pattern.format(num=rand_num)

            subject = tmpl["subject"].format(num=rand_num)
            body = tmpl["body"].format(safe_url=safe_url, num=rand_num)
            sender = tmpl["sender"]
            label = 0 # Safe

        # Combine subject + body text
        full_text = f"Subject: {subject}\nSender: {sender}\n\n{body}"
        records.append({
            "subject": subject,
            "sender": sender,
            "body": body,
            "full_text": full_text,
            "label": label,
            "label_name": "Phishing" if label == 1 else "Safe"
        })

    df = pd.DataFrame(records)
    df.to_csv(output_path, index=False)
    print(f"Generated {len(df)} email dataset records at {output_path}")
    print(f"Label distribution:\n{df['label_name'].value_counts()}")
    return df

if __name__ == "__main__":
    generate_phishing_dataset()
