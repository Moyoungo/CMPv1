package com.cmp.protocol.dto;

public class ErrorResponse {
    public String code;
    public String message;
    public String requestId;
    public ErrorResponse(){}
    public ErrorResponse(String code, String message, String requestId){
        this.code=code; this.message=message; this.requestId=requestId;
    }
}