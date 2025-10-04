package com.cmp.admin;
import static spark.Spark.*; public class AdminApp{ public static void main(String[] a){ port(a.length>0?Integer.parseInt(a[0]):9090); get("/",(rq,rs)->"CMP Admin"); }}