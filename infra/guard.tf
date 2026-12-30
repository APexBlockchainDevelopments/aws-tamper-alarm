# The guard: tells you when somebody turns off or changes the alarm itself.
#
# It has its own rule and its own topic and no code, so nothing that breaks the alarm breaks the
# guard. The alarm in turn reports changes to the guard. To silence one is to ring the other.

locals {
  guard = "${var.name}-guard"

  # Where a call says what it changes, in the services this module uses.
  name_parameters  = ["alarmName", "alarmNames", "bucketName", "name", "roleName", "rule"]
  topic_parameters = ["resourceArn", "subscriptionArn", "topicArn"]
  topics           = "arn:${local.partition}:sns:${local.region}:${local.account}:"

  # The calls that change a part of the alarm, and the ones that change a part of the guard.
  changes_to = {
    for name in [var.name, local.guard] : name => concat(
      [for parameter in local.name_parameters : { requestParameters = { (parameter) = [{ prefix = name }] } }],
      [for parameter in local.topic_parameters : { requestParameters = { (parameter) = [{ prefix = "${local.topics}${name}" }] } }],
    )
  }

  # The ways to write the name of a function.
  is_own_function = [
    { prefix = var.name },
    { prefix = "${local.account}:function:${var.name}" },
    { prefix = "arn:${local.partition}:lambda:${local.region}:${local.account}:function:${var.name}" },
  ]
}

resource "aws_cloudwatch_event_rule" "guard" {
  name        = local.guard
  description = "Tells when somebody changes the alarm, the key or the role that signs, or the trail"

  # Without the category, a trail that also records data events would send the guard its own mails.
  event_pattern = jsonencode({
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventCategory = ["Management"]
      "$or" = concat(
        local.changes_to[var.name],
        [
          { requestParameters = { functionName = local.is_own_function } },
          # Whoever gets into the role that signs decides what counts as shipped.
          { requestParameters = { roleName = [basename(var.signer_role_arn)] } },
          {
            eventSource       = ["kms.amazonaws.com"]
            eventName         = ["DisableKey", "PutKeyPolicy", "ScheduleKeyDeletion"]
            requestParameters = { keyId = [aws_kms_key.signing.key_id, aws_kms_key.signing.arn] }
          },
          {
            eventSource = ["cloudtrail.amazonaws.com"]
            eventName   = ["DeleteTrail", "PutEventSelectors", "StopLogging", "UpdateTrail"]
          },
          { eventName = ["PutAlarmMuteRule"] },
        ],
      )
    }
  })
}

resource "aws_cloudwatch_event_target" "guard" {
  rule = aws_cloudwatch_event_rule.guard.name
  arn  = aws_sns_topic.guard.arn

  input_transformer {
    input_paths = {
      call = "$.detail.eventName"
      who  = "$.detail.userIdentity.arn"
      from = "$.detail.sourceIPAddress"
      time = "$.detail.eventTime"
    }
    input_template = "\"Somebody changed ${var.name} or something it depends on, or tried to: <call> by <who> from <from> at <time>. If that wasn't you, don't trust its silence.\""
  }
}

resource "aws_sns_topic" "guard" {
  name = local.guard
}

resource "aws_sns_topic_subscription" "guard" {
  topic_arn = aws_sns_topic.guard.arn
  protocol  = "email"
  endpoint  = var.email
}

resource "aws_sns_topic_policy" "guard" {
  arn    = aws_sns_topic.guard.arn
  policy = data.aws_iam_policy_document.guard_topic.json
}

data "aws_iam_policy_document" "guard_topic" {
  statement {
    sid       = "TheGuard"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.guard.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.guard.arn]
    }
  }

  statement {
    sid       = "TheTwoAlarmsBelow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.guard.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_metric_alarm.silent.arn, aws_cloudwatch_metric_alarm.failing.arn]
    }
  }
}

# Silence is a signal too.

resource "aws_cloudwatch_metric_alarm" "silent" {
  alarm_name          = "${var.name}-silent"
  alarm_description   = "${var.name} hasn't run. Nobody is checking your functions."
  namespace           = "AWS/Lambda"
  metric_name         = "Invocations"
  dimensions          = { FunctionName = aws_lambda_function.alarm.function_name }
  statistic           = "Sum"
  period              = 3600 * var.check_every_hours * 2
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.guard.arn]
}

resource "aws_cloudwatch_metric_alarm" "failing" {
  alarm_name          = "${var.name}-failing"
  alarm_description   = "${var.name} ran into an error, so some functions may be unchecked. Its log says which."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.alarm.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.guard.arn]
}
