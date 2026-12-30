output "signer" {
  description = "Settings for the signing command. Nothing in here is secret."
  value = {
    bucket    = aws_s3_bucket.releases.id
    keyId     = aws_kms_key.signing.arn
    publicKey = data.aws_kms_public_key.signing.public_key_pem
    region    = local.region
    prefix    = var.watch_prefix
  }
}

output "signer_policy" {
  description = "What the role that signs needs, as a policy document."
  value       = data.aws_iam_policy_document.signer.json
}
