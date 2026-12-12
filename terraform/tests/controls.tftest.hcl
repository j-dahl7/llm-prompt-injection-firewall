# Plan only. All providers are replaced before any AWS or archive operation.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
}
mock_provider "archive" {}

variables {
  api_secret_arn         = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-client-ABCDEF"
  fingerprint_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-hmac-ABCDEF"
  alarm_topic_arn        = "arn:aws:sns:us-east-1:123456789012:example-alerts"
  allowed_origins        = ["https://example.org"]
}

run "reviewed_defaults" {
  command = plan

  assert {
    condition     = aws_lambda_function.firewall.reserved_concurrent_executions == 2
    error_message = "Reserved concurrency must be bounded."
  }
  assert {
    condition = alltrue([for alarm in [aws_cloudwatch_metric_alarm.attack_spike, aws_cloudwatch_metric_alarm.errors] :
      alarm.actions_enabled && length(alarm.alarm_actions) == 1 && contains(alarm.alarm_actions, var.alarm_topic_arn) &&
      length(alarm.ok_actions) == 1 && contains(alarm.ok_actions, var.alarm_topic_arn)
    ])
    error_message = "Both alarm and recovery transitions must reach the reviewed topic."
  }
  assert {
    condition = (
      aws_lambda_function.firewall.environment[0].variables["API_SECRET_ARN"] == var.api_secret_arn &&
      aws_lambda_function.firewall.environment[0].variables["FINGERPRINT_SECRET_ARN"] == var.fingerprint_secret_arn &&
      !contains(keys(aws_lambda_function.firewall.environment[0].variables), "API_SHARED_SECRET")
    )
    error_message = "Pass only distinct key references to the runtime."
  }
}

run "reject_same_secret" {
  command = plan
  variables {
    fingerprint_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-client-ABCDEF"
  }
  expect_failures = [aws_lambda_function.firewall]
}

run "reject_cross_account" {
  command = plan
  variables {
    alarm_topic_arn = "arn:aws:sns:us-east-1:999999999999:example-other-account"
  }
  expect_failures = [aws_lambda_function.firewall]
}

run "reject_wrong_region" {
  command = plan
  variables {
    api_secret_arn = "arn:aws:secretsmanager:us-west-2:123456789012:secret:example-client-ABCDEF"
  }
  expect_failures = [aws_lambda_function.firewall]
}

run "reject_unbounded_concurrency" {
  command = plan
  variables {
    reserved_concurrency = -1
  }
  expect_failures = [var.reserved_concurrency]
}

run "reject_malformed_arn" {
  command = plan
  variables {
    fingerprint_secret_arn = "*"
  }
  expect_failures = [var.fingerprint_secret_arn]
}
