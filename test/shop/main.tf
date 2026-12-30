# A small shop to attack: two functions, the alarm that watches them, and the role that signs.
# The tests run it against moto, a simulated AWS on this computer.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.70.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

variable "builds" {
  description = "The folder with one zip file for each function"
  type        = string
}

variable "functions" {
  description = "The functions of the shop, with their variables"
  type        = map(map(string))
  default = {
    shop-checkout = { PAYMENTS_API = "https://payments.example.com", TABLE = "orders" }
    shop-refunds  = { TABLE = "refunds" }
  }
}

module "tamper_alarm" {
  source = "../../infra"

  email           = "security@example.com"
  watch_prefix    = "shop-"
  signer_role_arn = aws_iam_role.signer.arn
}

resource "aws_lambda_function" "shop" {
  for_each = var.functions

  function_name    = each.key
  role             = aws_iam_role.shop.arn
  runtime          = "nodejs24.x"
  handler          = "index.handler"
  filename         = "${var.builds}/${each.key}.zip"
  source_code_hash = filebase64sha256("${var.builds}/${each.key}.zip")
  publish          = true

  environment {
    variables = each.value
  }
}

resource "aws_lambda_alias" "live" {
  for_each = aws_lambda_function.shop

  name             = "live"
  function_name    = each.value.function_name
  function_version = each.value.version
}

resource "aws_iam_role" "shop" {
  name               = "shop"
  assume_role_policy = data.aws_iam_policy_document.lambda_may_use.json
}

resource "aws_iam_role" "admin" {
  name               = "admin"
  assume_role_policy = data.aws_iam_policy_document.lambda_may_use.json
}

data "aws_iam_policy_document" "lambda_may_use" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# GitHub Actions signs with one role and deploys with another. This one is only for jobs that run in
# the environment "sign" of the shop's repository. No service in the account may use it, because then
# anybody who may pass it to that service could sign.

resource "aws_iam_role" "signer" {
  name               = "signer"
  assume_role_policy = data.aws_iam_policy_document.github_may_sign.json
}

data "aws_iam_policy_document" "github_may_sign" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:octo-org@123456/shop@456789:environment:sign"]
    }
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role_policy" "signer" {
  name   = "sign-releases"
  role   = aws_iam_role.signer.id
  policy = module.tamper_alarm.signer_policy
}

output "signer" {
  value = module.tamper_alarm.signer
}
