# Risk 1: Security group open to entire internet on SSH


resource "aws_security_group" "app_sg" {
  name        = "app-server-sg"
  description = "Security group for app server"


  ingress {
    description = "SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}


# Risk 2: S3 bucket with no protection against accidental deletion


resource "aws_s3_bucket" "data_bucket" {
  bucket = "infra-risk-copilot-demo-data"
}





# Test resource for live PR demo


resource "aws_s3_bucket" "test_pr_bucket" {
  bucket = "infra-risk-copilot-pr-test-bucket"
}
