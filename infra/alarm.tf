# The alarm: a function that compares what runs with what was signed.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region
  package   = "${path.module}/../dist/alarm.zip"
}

resource "aws_lambda_function" "alarm" {
  function_name = var.name
  description   = "Warns when a function isn't what was signed"
  role          = aws_iam_role.alarm.arn
  handler       = "alarm.handler"
  runtime       = "nodejs24.x"
  memory_size   = 256
  timeout       = 900
  filename      = local.package
  code_sha256   = filebase64sha256(local.package)

  environment {
    variables = {
      PUBLIC_KEY      = data.aws_kms_public_key.signing.public_key_pem
      RELEASES_BUCKET = aws_s3_bucket.releases.id
      TOPIC_ARN       = aws_sns_topic.alarm.arn
      WATCH_PREFIX    = var.watch_prefix
    }
  }

  depends_on = [aws_cloudwatch_log_group.alarm, aws_iam_role_policy.alarm]
}

resource "aws_cloudwatch_log_group" "alarm" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = 90
}

resource "aws_iam_role" "alarm" {
  name               = var.name
  assume_role_policy = data.aws_iam_policy_document.lambda_may_use_role.json
}

data "aws_iam_policy_document" "lambda_may_use_role" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "alarm" {
  name   = "look-and-tell"
  role   = aws_iam_role.alarm.id
  policy = data.aws_iam_policy_document.alarm.json
}

# The alarm can look and it can tell. It can't change anything it watches.
data "aws_iam_policy_document" "alarm" {
  statement {
    sid       = "LookAtTheFunctions"
    actions   = ["lambda:ListAliases", "lambda:ListVersionsByFunction"]
    resources = ["arn:${local.partition}:lambda:${local.region}:${local.account}:function:${var.watch_prefix}*"]
  }

  statement {
    sid       = "FindTheNewestRelease"
    actions   = ["s3:ListBucketVersions"]
    resources = [aws_s3_bucket.releases.arn]
  }

  statement {
    sid       = "ReadReleases"
    actions   = ["s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.releases.arn}/releases/*"]
  }

  statement {
    sid       = "Tell"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alarm.arn]
  }

  statement {
    sid       = "WriteItsLog"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.alarm.arn}:*"]
  }
}

resource "aws_sns_topic" "alarm" {
  name = var.name
}

resource "aws_sns_topic_subscription" "alarm" {
  topic_arn = aws_sns_topic.alarm.arn
  protocol  = "email"
  endpoint  = var.email
}

# Two reasons to run: the time has come, or somebody changed a function.

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name}-schedule"
  description         = "Checks every signed function"
  schedule_expression = var.check_every_hours == 1 ? "rate(1 hour)" : "rate(${var.check_every_hours} hours)"
}

resource "aws_cloudwatch_event_rule" "change" {
  name        = "${var.name}-change"
  description = "Checks a function as soon as somebody changes it"

  # No filter on names, neither of functions nor of calls. The caller decides how to write a
  # function's name, and AWS adds the date of the API version to the name of the call.
  event_pattern = jsonencode({
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventCategory = ["Management"]
      "$or"         = concat([{ eventSource = ["lambda.amazonaws.com"] }], local.changes_to[local.guard])
    }
  })
}

resource "aws_cloudwatch_event_target" "alarm" {
  for_each = {
    schedule = aws_cloudwatch_event_rule.schedule.name
    change   = aws_cloudwatch_event_rule.change.name
  }

  rule = each.value
  arn  = aws_lambda_function.alarm.arn
}

resource "aws_lambda_permission" "events" {
  for_each = {
    schedule = aws_cloudwatch_event_rule.schedule.arn
    change   = aws_cloudwatch_event_rule.change.arn
  }

  statement_id  = "events-${each.key}"
  function_name = aws_lambda_function.alarm.function_name
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}
