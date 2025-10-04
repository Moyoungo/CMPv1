package com.cmp.protocol.util;
import com.fasterxml.jackson.core.JsonProcessingException; import com.fasterxml.jackson.databind.ObjectMapper; import com.fasterxml.jackson.databind.SerializationFeature;
public final class JsonUtil{
  private static final ObjectMapper M = new ObjectMapper().disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
  private JsonUtil(){} public static String toJson(Object o){ try{return M.writeValueAsString(o);}catch(JsonProcessingException e){throw new RuntimeException(e);} }
  public static <T> T fromJson(String s, Class<T> t){ try{return M.readValue(s,t);}catch(Exception e){throw new RuntimeException(e);} }
  public static ObjectMapper mapper(){return M;}
}